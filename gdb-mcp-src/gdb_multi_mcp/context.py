"""Compact stop-context assembly: current frame + backtrace + locals."""

from __future__ import annotations

import re
from typing import Any, Optional

from .mi.channel import MIChannel, MIError

_DEFAULT_BT_DEPTH = 10


def _compact_frame(frame: dict[str, Any]) -> dict[str, Any]:
    keys = ("level", "addr", "func", "file", "fullname", "line", "from")
    return {k: frame[k] for k in keys if k in frame}


async def get_backtrace(channel: MIChannel, max_frames: int = _DEFAULT_BT_DEPTH) -> list[dict[str, Any]]:
    rec = await channel.command(f"-stack-list-frames 0 {max_frames - 1}")
    stack: Any = rec.results.get("stack") or []
    # mi2 emits stack=[frame={...},frame={...}] which parses to {"frame": [...]}
    if isinstance(stack, dict):
        stack = stack.get("frame") or []
    return [_compact_frame(f) for f in stack if isinstance(f, dict)]


async def get_locals(channel: MIChannel) -> dict[str, Any]:
    for mode in ("--simple-values", "--all-values"):
        try:
            rec = await channel.command(f"-stack-list-variables {mode}")
        except MIError:
            continue
        out: dict[str, Any] = {}
        for var in rec.results.get("variables") or []:
            if isinstance(var, dict) and "name" in var:
                out[var["name"]] = var.get("value")
        return out
    return {}


async def snapshot(
    channel: MIChannel,
    *,
    stop: Optional[dict[str, Any]] = None,
    max_frames: int = _DEFAULT_BT_DEPTH,
) -> dict[str, Any]:
    """One-shot context snapshot. Tolerant of states where the stack is gone
    (e.g. inferior exited) — those fields simply come back empty."""
    ctx: dict[str, Any] = {"stop": stop or {}}
    try:
        rec = await channel.command("-stack-info-frame")
        frame = rec.results.get("frame")
        ctx["frame"] = _compact_frame(frame) if isinstance(frame, dict) else None
    except MIError:
        ctx["frame"] = None
    try:
        ctx["backtrace"] = await get_backtrace(channel, max_frames)
    except MIError:
        ctx["backtrace"] = []
    ctx["locals"] = await get_locals(channel) if ctx["frame"] else {}
    return ctx


def stop_info(stopped_results: dict[str, Any]) -> dict[str, Any]:
    """Compact description of a *stopped record."""
    out: dict[str, Any] = {"reason": stopped_results.get("reason", "unknown")}
    for src, dst in (
        ("signal-name", "signal"),
        ("signal-meaning", "signal_meaning"),
        ("thread-id", "thread_id"),
        ("stopped-threads", "stopped_threads"),
        ("exit-code", "exit_code"),
        ("bkptno", "breakpoint"),
    ):
        if src in stopped_results:
            out[dst] = stopped_results[src]
    frame = stopped_results.get("frame")
    if isinstance(frame, dict):
        out["frame"] = _compact_frame(frame)
    return out


# ------------------------------------------------------------------ #
# Helpers reused by dashboard / source_context / near_pc
# ------------------------------------------------------------------ #

_LINE_RE = re.compile(r"^\s*(\d+)\s+(.*)")


async def get_source_lines(
    channel: MIChannel,
    *,
    center_line: Optional[int] = None,
    window: int = 10,
) -> dict[str, Any]:
    """Return source lines around the current stop position.

    Returns ``{"file": ..., "lines": [{"line": N, "text": ..., "current": bool}, ...]}``.
    Tolerant of missing debug info (returns empty ``lines``).
    """
    try:
        rec = await channel.command("-stack-info-frame")
        frame = rec.results.get("frame") or {}
        src_file = frame.get("fullname") or frame.get("file")
        line_no = center_line or int(frame.get("line", 0))
    except (MIError, ValueError, TypeError):
        return {"file": None, "lines": []}

    if not src_file or not line_no:
        return {"file": src_file, "lines": []}

    start = max(1, line_no - window)
    end = line_no + window
    try:
        rec = await channel.command(f'-file-list-exec-source-lines -s "{src_file}" -l {start} -n {end - start + 1}')
        raw_lines = rec.results.get("lines") or []
    except MIError:
        raw_lines = []

    out: list[dict[str, Any]] = []
    seen_lines: set[int] = set()
    if isinstance(raw_lines, list):
        for entry in raw_lines:
            if isinstance(entry, dict):
                ln = entry.get("line")
                if ln is not None and ln not in seen_lines:
                    seen_lines.add(ln)
                    text = entry.get("content", "")
                    out.append({"line": ln, "text": text, "current": ln == line_no})
    # Fallback: parse console from -data-list-lines if MI source unavailable.
    if not out:
        try:
            await channel.command('-interpreter-exec console "list {0},{1}"'.format(start, end))
            buf_lines = list(channel.console_buffer)
            channel.console_buffer.clear()
            for buf in buf_lines:
                m = _LINE_RE.match(buf.strip())
                if m:
                    ln = int(m.group(1))
                    if ln not in seen_lines:
                        seen_lines.add(ln)
                        out.append({"line": ln, "text": m.group(2), "current": ln == line_no})
        except MIError:
            pass

    return {"file": src_file, "current_line": line_no, "lines": out}


async def get_near_pc(
    channel: MIChannel,
    *,
    before: int = 5,
    after: int = 10,
) -> dict[str, Any]:
    """Return disassembly around the current PC with the current instruction marked."""
    try:
        pc_rec = await channel.command('-data-evaluate-expression "$pc"')
        pc_str = str(pc_rec.results.get("value", "0")).split()[0]
        pc_int = int(pc_str, 16)
    except (MIError, ValueError):
        return {"pc": None, "instructions": []}

    # Get a generous range to cover `before` instructions.
    # Ensure at least some range even when before/after are 0.
    margin_before = max(before, 1) * 15
    margin_after = max(after, 1) * 15
    start = f"{hex(pc_int - margin_before)}"
    end = f"{hex(pc_int + margin_after)}"
    try:
        rec = await channel.command(f'-data-disassemble -s "{start}" -e "{end}" -- 0')
        insns = rec.results.get("asm_insns") or []
    except MIError:
        return {"pc": pc_str, "instructions": []}

    result: list[dict[str, Any]] = []
    # Normalize PC to integer for reliable comparison (disassembly addresses
    # may be zero-padded while $pc is not, e.g. 0x00007ff... vs 0x7ff...).
    try:
        pc_int_cmp = int(pc_str, 16)
    except ValueError:
        pc_int_cmp = -1
    for insn in (insns if isinstance(insns, list) else []):
        if not isinstance(insn, dict):
            continue
        addr = insn.get("address", "")
        try:
            addr_int = int(addr, 16)
        except ValueError:
            addr_int = -1
        result.append({
            "addr": addr,
            "inst": insn.get("inst", ""),
            "current": addr_int == pc_int_cmp,
        })
    # Trim to requested window around current instruction.
    current_idx = next((i for i, r in enumerate(result) if r["current"]), len(result) // 2)
    lo = max(0, current_idx - before)
    hi = min(len(result), current_idx + after + 1)
    return {"pc": pc_str, "instructions": result[lo:hi]}


async def get_registers_compact(channel: MIChannel) -> dict[str, str]:
    """Return all scalar registers as hex name→value pairs."""
    try:
        name_rec = await channel.command("-data-list-register-names")
        all_names: list[str] = name_rec.results.get("register-names") or []
        wanted = [n for n in all_names if n]
        nums = [i for i, n in enumerate(all_names) if n in wanted]
        # Batch register queries to avoid overly long MI commands.
        out: dict[str, str] = {}
        batch_size = 64
        for batch_start in range(0, len(nums), batch_size):
            batch = nums[batch_start:batch_start + batch_size]
            val_rec = await channel.command(
                "-data-list-register-values x " + " ".join(str(n) for n in batch)
            )
            for entry in val_rec.results.get("register-values") or []:
                idx = int(entry.get("number", -1))
                value = entry.get("value")
                if not (0 <= idx < len(all_names) and all_names[idx] and isinstance(value, str)):
                    continue
                if value.startswith("0x") or value.lstrip("-").replace(".", "", 1).isdigit():
                    out[all_names[idx]] = value
        return out
    except MIError:
        return {}


async def get_stack_view(
    channel: MIChannel,
    *,
    count: int = 16,
    offset: int = 0,
) -> dict[str, Any]:
    """Read stack memory starting from $sp + offset, returning pointer-width values."""
    try:
        sp_rec = await channel.command('-data-evaluate-expression "$sp"')
        sp_str = str(sp_rec.results.get("value", "0")).split()[0]
        sp_int = int(sp_str, 16)
    except (MIError, ValueError):
        return {"sp": None, "entries": []}

    # Determine pointer size.
    try:
        ps_rec = await channel.command('-data-evaluate-expression "sizeof(void*)"')
        ptr_size = int(str(ps_rec.results.get("value", "8")).strip())
    except (MIError, ValueError):
        ptr_size = 8

    start_addr = sp_int + offset
    read_size = count * ptr_size
    try:
        rec = await channel.command(f"-data-read-memory-bytes {hex(start_addr)} {read_size}")
        mem = (rec.results.get("memory") or [{}])[0]
        contents = mem.get("contents", "")
    except MIError:
        return {"sp": hex(sp_int), "entries": []}

    entries: list[dict[str, Any]] = []
    for i in range(0, len(contents), ptr_size * 2):
        chunk = contents[i:i + ptr_size * 2]
        if len(chunk) < ptr_size * 2:
            break
        raw_bytes = bytes.fromhex(chunk)
        val = int.from_bytes(raw_bytes, byteorder="little")
        entry_addr = start_addr + i // 2
        entry: dict[str, Any] = {"addr": hex(entry_addr), "value": hex(val)}
        if entry_addr == sp_int:
            entry["annotation"] = "$sp"
        # Try symbol resolution for non-zero values.
        if val != 0:
            try:
                sym_rec = await channel.command(
                    f'-data-evaluate-expression "(void*){hex(val)}"'
                )
                sym_str = str(sym_rec.results.get("value", ""))
                if "<" in sym_str:
                    entry["symbol"] = sym_str.split("<")[-1].rstrip(">")
            except MIError:
                pass
        entries.append(entry)

    return {"sp": hex(sp_int), "ptr_size": ptr_size, "entries": entries}


async def get_threads_compact(channel: MIChannel) -> dict[str, Any]:
    """Return a compact thread list with current thread highlighted."""
    try:
        rec = await channel.command("-thread-info")
        ths = [
            {
                "id": t.get("id"),
                "target_id": t.get("target-id"),
                "state": t.get("state"),
                "func": (t.get("frame") or {}).get("func"),
                "name": t.get("name"),
            }
            for t in rec.results.get("threads") or []
            if isinstance(t, dict)
        ]
        return {
            "current_thread_id": rec.results.get("current-thread-id"),
            "threads": ths,
        }
    except MIError:
        return {"current_thread_id": None, "threads": []}
