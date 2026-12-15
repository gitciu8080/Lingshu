"""Memory analysis tools (pwndbg-style: vmmap, telescope, hexdump, search)."""

from __future__ import annotations

import re
from typing import Any, Optional

from ..errors import GDBError, InvalidState, ok
from ..mi.channel import MIError
from ..session import SessionState
from . import guarded

# Regex for `info proc mappings` output lines (Linux /proc/PID/maps format).
_VMMap_RE = re.compile(
    r"^\s*(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s*(.*)"
)

_HEX_PAIR_RE = re.compile(r"([0-9a-fA-F]{2})")

# Regex for `maint info sections` output lines.
_SECTION_LINE_RE = re.compile(
    r"^\s*(?:\[?\d+\]?\s+)?(\.\S+)\s+(0x[0-9a-fA-F]+)[\s-]+"
    r"(0x[0-9a-fA-F]+).*?(?:(ALLOC|LOAD|READONLY|CODE|DATA|ROM).*?)?$"
)


def _require_stopped(sess) -> None:
    if sess.state == SessionState.RUNNING:
        raise InvalidState("inferior is running; interrupt first")
    if sess.state == SessionState.EXITED:
        raise InvalidState("inferior has exited; restart or close the session")
    if sess.state == SessionState.IDLE:
        raise InvalidState("no inferior is running; start the program first")


async def _get_ptr_size(sess) -> int:
    """Return the target pointer size in bytes (4 or 8)."""
    try:
        rec = await sess.channel.command('-data-evaluate-expression "sizeof(void*)"')
        val = str(rec.results.get("value", "8")).strip()
        return int(val)
    except Exception:
        return 8


async def _eval_addr(sess, expression: str) -> int:
    """Evaluate an expression and return its address as an integer."""
    # Escape embedded double-quotes to avoid breaking the MI command.
    safe_expr = expression.replace('"', '\\"')
    rec = await sess.channel.command(f'-data-evaluate-expression "{safe_expr}"')
    raw = str(rec.results.get("value", "0")).split()[0]
    return int(raw, 16) if raw.startswith("0x") else int(raw)


def _hex_bytes_to_str(hex_str: str) -> str:
    """Convert a hex byte string like '48656c6c6f' to ASCII (printable only)."""
    chars = []
    for m in _HEX_PAIR_RE.finditer(hex_str):
        b = int(m.group(1), 16)
        chars.append(chr(b) if 32 <= b < 127 else ".")
    return "".join(chars)


async def _read_ptr_at(sess, addr: int, ptr_size: int) -> Optional[int]:
    """Read a pointer value at the given address. Returns None on failure."""
    try:
        rec = await sess.channel.command(f"-data-read-memory-bytes {hex(addr)} {ptr_size}")
        mem = (rec.results.get("memory") or [{}])[0]
        contents = mem.get("contents", "")
        if not contents:
            return None
        # MI returns little-endian hex; reverse for the integer value.
        raw_bytes = bytes.fromhex(contents)
        return int.from_bytes(raw_bytes, byteorder="little")
    except Exception:
        return None


async def _get_heap_bounds(sess) -> Optional[tuple[int, int]]:
    """Return (heap_start, heap_end) if detectable, else None."""
    try:
        await sess.channel.command(
            '-interpreter-exec console "info proc mappings"'
        )
        lines = list(sess.channel.console_buffer)
        sess.channel.console_buffer.clear()
        for line in lines:
            m = re.search(
                r"(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+).*\[heap\]", line, re.IGNORECASE
            )
            if m:
                return int(m.group(1), 16), int(m.group(2), 16)
    except Exception:
        try:
            sess.channel.console_buffer.clear()
        except Exception:
            pass
    return None


def register(mcp: Any, manager: Any, config: Any) -> None:

    @mcp.tool()
    @guarded("vmmap")
    async def vmmap(session_id: str) -> dict[str, Any]:
        """Show the virtual memory map (like pwndbg's `vmmap` or `info proc mappings`).
        Returns a list of mapped regions with start, end, size, offset, perms and objfile."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            regions: list[dict[str, Any]] = []

            # Attempt Linux-style /proc/PID/maps via info proc mappings.
            try:
                await sess.channel.command(
                    '-interpreter-exec console "info proc mappings"'
                )
                lines = list(sess.channel.console_buffer)
                sess.channel.console_buffer.clear()
                for line in lines:
                    m = _VMMap_RE.match(line.strip())
                    if m:
                        start = int(m.group(1), 16)
                        end = int(m.group(2), 16)
                        size = int(m.group(3), 16)
                        offset = int(m.group(4), 16)
                        objfile = m.group(5).strip()
                        regions.append({
                            "start": hex(start),
                            "end": hex(end),
                            "size": size,
                            "offset": hex(offset),
                            "objfile": objfile,
                        })
            except MIError:
                sess.channel.console_buffer.clear()

            if not regions:
                # Fallback: use -file-list-exec-sections for section info.
                try:
                    rec = await sess.channel.command("-file-list-exec-sections")
                    sections = rec.results.get("sections") or []
                    for sec in sections:
                        if isinstance(sec, dict):
                            regions.append({
                                "name": sec.get("name", ""),
                                "start": sec.get("addr", ""),
                                "end": sec.get("endaddr", ""),
                                "size": sec.get("size", 0),
                                "flags": sec.get("flags", ""),
                            })
                except MIError:
                    pass

            if not regions:
                # Final fallback: parse 'maint info sections' console output.
                try:
                    await sess.channel.command(
                        '-interpreter-exec console "maint info sections"'
                    )
                    mlines = list(sess.channel.console_buffer)
                    sess.channel.console_buffer.clear()
                    for line in mlines:
                        m = _SECTION_LINE_RE.match(line.strip())
                        if m:
                            regions.append({
                                "name": m.group(1),
                                "start": m.group(2),
                                "end": m.group(3),
                                "flags": m.group(4) or "",
                            })
                except MIError:
                    sess.channel.console_buffer.clear()

            return ok(session_id=sess.id, regions=regions)

    @mcp.tool()
    @guarded("telescope")
    async def telescope(
        session_id: str,
        address: str,
        count: int = 8,
    ) -> dict[str, Any]:
        """Dereference a pointer chain starting at `address`, showing each level.
        Like pwndbg's `telescope`/`deref`. Detects circular references.
        `address` can be a hex address ("0x7fff...") or expression ("&var")."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            ptr_size = await _get_ptr_size(sess)
            # Resolve initial address.
            try:
                start_addr = await _eval_addr(sess, address)
            except Exception:
                # Try as literal hex.
                try:
                    start_addr = int(address, 16)
                except ValueError:
                    raise GDBError(
                        f"cannot resolve address {address!r}; "
                        "use a hex literal (0x...) or a valid expression"
                    )

            chain: list[dict[str, Any]] = []
            seen: set[int] = set()
            current = start_addr
            # Cache heap bounds for heap-aware annotations.
            heap_bounds = await _get_heap_bounds(sess)
            for level in range(count):
                entry: dict[str, Any] = {"level": level, "addr": hex(current)}
                if current in seen:
                    entry["value"] = hex(current)
                    entry["annotation"] = "[circular]"
                    chain.append(entry)
                    break
                seen.add(current)

                val = await _read_ptr_at(sess, current, ptr_size)
                if val is None:
                    entry["value"] = "?"
                    entry["annotation"] = "[unreadable]"
                    chain.append(entry)
                    break

                entry["value"] = hex(val)
                # Try to get a symbol annotation for the value.
                try:
                    sym_rec = await sess.channel.command(
                        f'-data-evaluate-expression "(void*){hex(val)}"'
                    )
                    sym_val = str(sym_rec.results.get("value", ""))
                    if "<" in sym_val:
                        entry["symbol"] = sym_val.split("<", 1)[1].rstrip(">")
                except Exception:
                    pass

                # Heap-aware annotation: if val points into the heap,
                # try to parse the chunk header and annotate.
                if heap_bounds and heap_bounds[0] <= val < heap_bounds[1]:
                    chunk_addr = val - ptr_size * 2
                    try:
                        hdr = await sess.channel.command(
                            f"-data-read-memory-bytes {hex(chunk_addr)} {ptr_size * 2}"
                        )
                        hdr_mem = (hdr.results.get("memory") or [{}])[0]
                        hdr_hex = hdr_mem.get("contents", "")
                        if len(hdr_hex) >= ptr_size * 4:
                            size_field = int.from_bytes(
                                bytes.fromhex(hdr_hex[ptr_size * 2:ptr_size * 4]),
                                byteorder="little",
                            )
                            real_size = size_field & ~0x7
                            entry["heap"] = {
                                "chunk_addr": hex(chunk_addr),
                                "size": hex(real_size),
                                "prev_inuse": bool(size_field & 0x1),
                            }
                    except Exception:
                        pass

                chain.append(entry)

                if val == 0:
                    entry["annotation"] = "[NULL]"
                    break
                current = val

            return ok(session_id=sess.id, start=hex(start_addr), chain=chain)

    @mcp.tool()
    @guarded("hexdump")
    async def hexdump(
        session_id: str,
        address: str,
        size: int = 256,
    ) -> dict[str, Any]:
        """Classic hexdump view: address | hex bytes | ASCII.
        Like pwndbg's `hexdump`. `address` is hex or expression."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            # Evaluate the address expression to a concrete hex value.
            try:
                addr_int = await _eval_addr(sess, address)
            except Exception:
                try:
                    addr_int = int(address, 16)
                except ValueError:
                    raise GDBError(
                        f"cannot resolve address {address!r}; "
                        "use a hex literal (0x...) or a valid expression"
                    )
            addr_hex = hex(addr_int)
            rec = await sess.channel.command(f"-data-read-memory-bytes {addr_hex} {size}")
            mem = (rec.results.get("memory") or [{}])[0]
            contents = mem.get("contents", "")
            begin = mem.get("begin", addr_hex)

            # Format into rows of 16 bytes.
            rows: list[dict[str, Any]] = []
            for offset in range(0, len(contents), 32):  # 32 hex chars = 16 bytes
                row_hex = contents[offset:offset + 32]
                row_addr_int = int(begin, 16) + offset // 2
                ascii_str = _hex_bytes_to_str(row_hex)
                # Format hex with spaces every 2 chars, gap at 8 bytes.
                hex_pairs = [row_hex[i:i+2] for i in range(0, len(row_hex), 2)]
                if len(hex_pairs) > 8:
                    hex_display = " ".join(hex_pairs[:8]) + "  " + " ".join(hex_pairs[8:])
                else:
                    hex_display = " ".join(hex_pairs)
                rows.append({
                    "addr": hex(row_addr_int),
                    "hex": hex_display,
                    "ascii": ascii_str,
                })
            return ok(session_id=sess.id, address=begin, size=size, rows=rows)

    @mcp.tool()
    @guarded("search_memory")
    async def search_memory(
        session_id: str,
        pattern: str,
        start: Optional[str] = None,
        end: Optional[str] = None,
        type: str = "byte",
    ) -> dict[str, Any]:
        """Search for a byte/value pattern in memory. Like pwndbg's `search`.
        `type`: "byte" (hex like 0x41), "string", "int32", "int64".
        Without start/end, searches all writable mappings (may be slow)."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            type_flags = {"byte": "/b", "int32": "/w", "int64": "/g", "string": ""}
            flag = type_flags.get(type, "/b")
            # Sanitize pattern to prevent console command injection.
            safe_pattern = pattern.replace('"', '').replace("'", "").replace(";", "")
            # For string type, wrap in quotes so GDB treats it as a string literal.
            if type == "string":
                safe_pattern = f'"{safe_pattern}"'
            if start and end:
                cmd = f'find {flag} {start}, {end}, {safe_pattern}'
            else:
                # Without explicit range, try to search a reasonable default
                # region: the stack from $sp-0x1000 to $sp+0x1000.
                try:
                    sp_rec = await sess.channel.command('-data-evaluate-expression "$sp"')
                    sp_val = int(str(sp_rec.results.get("value", "0")).split()[0], 16)
                    search_start = max(0, sp_val - 0x1000)
                    search_end = sp_val + 0x1000
                    cmd = f'find {flag} {hex(search_start)}, {hex(search_end)}, {safe_pattern}'
                except Exception:
                    raise GDBError(
                        "search_memory requires start and end addresses "
                        "when the stack pointer is not available; "
                        "pass start= and end= parameters"
                    )
            # Escape inner double-quotes for the MI console command wrapper.
            escaped_cmd = cmd.replace('"', '\\"')
            await sess.channel.command(f'-interpreter-exec console "{escaped_cmd}"')
            lines = list(sess.channel.console_buffer)
            sess.channel.console_buffer.clear()

            hits: list[str] = []
            for line in lines:
                stripped = line.strip()
                if stripped.startswith("0x"):
                    hits.append(stripped)
            # Last line is often "N pattern found" summary.
            summary = ""
            for line in lines:
                if "found" in line.lower() or "pattern" in line.lower():
                    summary = line.strip()
                    break
            return ok(
                session_id=sess.id,
                pattern=pattern,
                type=type,
                hits=hits,
                hit_count=len(hits),
                summary=summary,
            )

    @mcp.tool()
    @guarded("find_pattern")
    async def find_pattern(
        session_id: str,
        pattern: str,
        section: Optional[str] = None,
    ) -> dict[str, Any]:
        """Search for a byte pattern within a named section or all mapped memory.
        `section` can be a section name (e.g. ".text", ".data") or a special
        name ("heap", "stack"). Like pwndbg's `search -t bytes`."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            # Get memory regions to determine search range.
            regions: list[dict] = []
            try:
                await sess.channel.command(
                    '-interpreter-exec console "info proc mappings"'
                )
                lines = list(sess.channel.console_buffer)
                sess.channel.console_buffer.clear()
                for line in lines:
                    m = _VMMap_RE.match(line.strip())
                    if m:
                        regions.append({
                            "start": m.group(1),
                            "end": m.group(2),
                            "objfile": m.group(5).strip(),
                        })
            except MIError:
                sess.channel.console_buffer.clear()

            if not regions:
                # Fallback: search the stack region around $sp.
                try:
                    sp_rec = await sess.channel.command('-data-evaluate-expression "$sp"')
                    sp_val = int(str(sp_rec.results.get("value", "0")).split()[0], 16)
                    regions = [{
                        "start": hex(max(0, sp_val - 0x10000)),
                        "end": hex(sp_val + 0x10000),
                        "objfile": "[stack]",
                    }]
                except Exception:
                    raise GDBError(
                        "find_pattern requires memory mappings; "
                        "the inferior may not be running"
                    )

            if section and regions:
                # Filter regions by section name.
                section_lower = section.lower()
                matching = [
                    r for r in regions
                    if section_lower in r.get("objfile", "").lower()
                ]
                if not matching:
                    # Try section as a special keyword.
                    if section_lower == "stack":
                        matching = [r for r in regions if "[stack]" in r.get("objfile", "")]
                    elif section_lower == "heap":
                        matching = [r for r in regions if "[heap]" in r.get("objfile", "")]
                if not matching:
                    raise GDBError(
                        f"no memory region matches section {section!r}; "
                        "call vmmap to see available regions"
                    )
            else:
                matching = regions

            all_hits: list[dict[str, Any]] = []
            for region in matching[:10]:  # Limit to avoid excessive search.
                start = region["start"]
                end = region["end"]
                cmd = f'find /b {start}, {end}, {pattern}'
                try:
                    await sess.channel.command(f'-interpreter-exec console "{cmd}"')
                except MIError:
                    continue
                rlines = list(sess.channel.console_buffer)
                sess.channel.console_buffer.clear()
                for rline in rlines:
                    stripped = rline.strip()
                    if stripped.startswith("0x"):
                        all_hits.append({
                            "addr": stripped,
                            "region_start": start,
                            "region_objfile": region.get("objfile", ""),
                        })

            return ok(
                session_id=sess.id,
                pattern=pattern,
                section=section,
                hits=all_hits,
                hit_count=len(all_hits),
            )
