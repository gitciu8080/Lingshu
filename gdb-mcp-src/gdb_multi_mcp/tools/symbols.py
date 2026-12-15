"""Symbol and section inspection tools (pwndbg-style binary metadata queries)."""

from __future__ import annotations

import re
from typing import Any, Optional

from ..errors import GDBError, InvalidState, ok
from ..mi.channel import MIError
from ..session import SessionState
from . import guarded

# Parse "info functions" / "info variables" output lines.
_ADDR_LINE_RE = re.compile(r"^(0x[0-9a-fA-F]+)\s+(.+)")

# Parse "maint info sections" or -file-list-exec-sections.
_SECTION_LINE_RE = re.compile(
    r"^\s*(?:\[?\d+\]?\s+)?(\.[^\s]+)\s+(0x[0-9a-fA-F]+)[\s-]+"
    r"(0x[0-9a-fA-F]+).*?(?:(ALLOC|LOAD|READONLY|CODE|DATA|ROM).*?)?$"
)


def _require_stopped(sess) -> None:
    if sess.state == SessionState.RUNNING:
        raise InvalidState("inferior is running; interrupt first")
    if sess.state == SessionState.EXITED:
        raise InvalidState("inferior has exited; restart or close the session")
    if sess.state == SessionState.IDLE:
        raise InvalidState("no inferior is running; start the program first")


def _sanitize_console_arg(arg: str) -> str:
    """Remove characters that could break out of a console command string."""
    return arg.replace('"', '').replace("'", "").replace(";", "").replace("\\", "")


async def _find_section_by_name(sess, name: str) -> Optional[dict[str, Any]]:
    """Find a section by name, trying MI first then console fallback."""
    # Try MI structured output first.
    try:
        sec_rec = await sess.channel.command("-file-list-exec-sections")
        sections = sec_rec.results.get("sections") or []
        if isinstance(sections, dict):
            sections = sections.get("section") or []
        for sec in sections:
            if isinstance(sec, dict) and sec.get("name") == name:
                return sec
    except MIError:
        pass
    # Fallback: parse 'info files' console output.
    try:
        await sess.channel.command('-interpreter-exec console "info files"')
        flines = list(sess.channel.console_buffer)
        sess.channel.console_buffer.clear()
        file_re = re.compile(
            r"(0x[0-9a-fA-F]+)\s*-\s*(0x[0-9a-fA-F]+)\s+is\s+(\.\S+)"
        )
        for line in flines:
            fm = file_re.search(line)
            if fm and fm.group(3) == name:
                return {"name": name, "addr": fm.group(1), "endaddr": fm.group(2)}
    except MIError:
        sess.channel.console_buffer.clear()
    return None


def register(mcp: Any, manager: Any, config: Any) -> None:

    @mcp.tool()
    @guarded("symbol_lookup")
    async def symbol_lookup(session_id: str, query: str) -> dict[str, Any]:
        """Search for symbols (functions and variables) matching `query`.
        Like pwndbg's `lookup` / GDB's `info functions`/`info variables`.
        Returns matching symbol names with their addresses and source locations."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            results: list[dict[str, Any]] = []

            # Search functions.
            safe_query = _sanitize_console_arg(query)
            await sess.channel.command(
                f'-interpreter-exec console "info functions {safe_query}"'
            )
            lines = list(sess.channel.console_buffer)
            sess.channel.console_buffer.clear()

            for line in lines:
                stripped = line.strip()
                m = _ADDR_LINE_RE.match(stripped)
                if m:
                    results.append({
                        "kind": "function",
                        "addr": m.group(1),
                        "name": m.group(2).strip(),
                    })
                elif stripped and not stripped.startswith("All ") and not stripped.startswith("No "):
                    # Source file header line: "File path/to/file.c:"
                    if stripped.startswith("File "):
                        continue
                    results.append({"kind": "function", "name": stripped})

            # Also search variables.
            try:
                await sess.channel.command(
                    f'-interpreter-exec console "info variables {safe_query}"'
                )
                vlines = list(sess.channel.console_buffer)
                sess.channel.console_buffer.clear()
                for line in vlines:
                    stripped = line.strip()
                    m = _ADDR_LINE_RE.match(stripped)
                    if m:
                        results.append({
                            "kind": "variable",
                            "addr": m.group(1),
                            "name": m.group(2).strip(),
                        })
            except MIError:
                pass

            return ok(session_id=sess.id, query=query, symbols=results[:100])

    @mcp.tool()
    @guarded("info_sections")
    async def info_sections(
        session_id: str,
        name_filter: Optional[str] = None,
    ) -> dict[str, Any]:
        """List loaded sections (name, address, size, flags).
        Like pwndbg's `vmmap` section view or GDB's `info sections`.
        `name_filter` optionally filters by section name substring (e.g. ".text")."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            # Try MI first (structured), fall back to console.
            sections: list[dict[str, Any]] = []
            try:
                rec = await sess.channel.command("-file-list-exec-sections")
                raw = rec.results.get("sections") or []
                # Parser may collapse repeated keys: {"section": [{...}, ...]}.
                if isinstance(raw, dict):
                    raw = raw.get("section") or []
                if not isinstance(raw, list):
                    raw = []
                for sec in raw:
                    if isinstance(sec, dict):
                        entry: dict[str, Any] = {
                            "name": sec.get("name", ""),
                            "addr": sec.get("addr", ""),
                            "endaddr": sec.get("endaddr", ""),
                            "size": sec.get("size", 0),
                            "flags": sec.get("flags", ""),
                        }
                        if name_filter and name_filter.lower() not in entry["name"].lower():
                            continue
                        sections.append(entry)
            except MIError:
                pass

            if not sections:
                # Fallback: parse 'maint info sections' console output.
                try:
                    await sess.channel.command(
                        '-interpreter-exec console "maint info sections"'
                    )
                    mlines = list(sess.channel.console_buffer)
                    sess.channel.console_buffer.clear()
                    for line in mlines:
                        m = _SECTION_LINE_RE.match(line.strip())
                        if m:
                            name = m.group(1)
                            if name_filter and name_filter.lower() not in name.lower():
                                continue
                            sections.append({
                                "name": name,
                                "addr": m.group(2),
                                "endaddr": m.group(3),
                                "flags": m.group(4) or "",
                            })
                except MIError:
                    sess.channel.console_buffer.clear()

            if not sections:
                # Second fallback: 'info files' which lists sections on some platforms.
                try:
                    await sess.channel.command(
                        '-interpreter-exec console "info files"'
                    )
                    flines = list(sess.channel.console_buffer)
                    sess.channel.console_buffer.clear()
                    # Parse lines like: "0x401000 - 0x402000 is .text in /path/to/binary"
                    _FILE_RE = re.compile(
                        r"(0x[0-9a-fA-F]+)\s*-\s*(0x[0-9a-fA-F]+)\s+is\s+(\.\S+)"
                    )
                    for line in flines:
                        fm = _FILE_RE.search(line)
                        if fm:
                            name = fm.group(3)
                            if name_filter and name_filter.lower() not in name.lower():
                                continue
                            sections.append({
                                "name": name,
                                "addr": fm.group(1),
                                "endaddr": fm.group(2),
                                "flags": "",
                            })
                except MIError:
                    sess.channel.console_buffer.clear()

            return ok(session_id=sess.id, sections=sections)

    @mcp.tool()
    @guarded("info_functions")
    async def info_functions(
        session_id: str,
        pattern: Optional[str] = None,
    ) -> dict[str, Any]:
        """List defined functions (optionally filtered by `pattern` regex).
        Like GDB's `info functions`. Returns name, address and source file."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            cmd = f'info functions{(" " + _sanitize_console_arg(pattern)) if pattern else ""}'
            await sess.channel.command(f'-interpreter-exec console "{cmd}"')
            lines = list(sess.channel.console_buffer)
            sess.channel.console_buffer.clear()

            functions: list[dict[str, Any]] = []
            current_file: Optional[str] = None
            for line in lines:
                stripped = line.strip()
                if stripped.startswith("File "):
                    current_file = stripped[5:].rstrip(":")
                    continue
                if stripped.startswith("All ") or stripped.startswith("No "):
                    continue
                m = _ADDR_LINE_RE.match(stripped)
                if m:
                    functions.append({
                        "addr": m.group(1),
                        "name": m.group(2).strip().rstrip(";"),
                        "file": current_file,
                    })
                elif stripped and not stripped.startswith("Non-debugging"):
                    functions.append({"name": stripped.rstrip(";"), "file": current_file})

            return ok(session_id=sess.id, functions=functions[:200])

    @mcp.tool()
    @guarded("plt_entries")
    async def plt_entries(session_id: str) -> dict[str, Any]:
        """List PLT (Procedure Linkage Table) entries by disassembling the .plt
        section. Shows each PLT stub's address and target function name."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            # Find .plt section bounds (MI first, then console fallback).
            plt_sec = await _find_section_by_name(sess, ".plt")
            if not plt_sec:
                raise GDBError(
                    "no .plt section found in loaded binary; "
                    "this is expected for statically linked or PE binaries"
                )
            try:
                start = plt_sec.get("addr", "")
                end = plt_sec.get("endaddr", "")
                rec = await sess.channel.command(
                    f'-data-disassemble -s "{start}" -e "{end}" -- 0'
                )
                insns = rec.results.get("asm_insns") or []
                entries: list[dict[str, Any]] = []
                for insn in insns:
                    if not isinstance(insn, dict):
                        continue
                    inst = insn.get("inst", "")
                    addr = insn.get("address", "")
                    # PLT stubs typically end with a jump to GOT or plt resolver.
                    if "jmp" in inst.lower() and "<" in inst:
                        target = inst.split("<")[-1].rstrip(">")
                        entries.append({"addr": addr, "target": target, "inst": inst})
                return ok(session_id=sess.id, plt=entries)
            except MIError as e:
                raise GDBError(f"failed to read PLT: {e}") from e

    @mcp.tool()
    @guarded("got_entries")
    async def got_entries(session_id: str) -> dict[str, Any]:
        """List GOT (Global Offset Table) entries. Reads the .got/.got.plt
        section contents and resolves each pointer to its target symbol."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            # Find .got or .got.plt section (MI first, then console fallback).
            got_sec = await _find_section_by_name(sess, ".got.plt")
            if not got_sec:
                got_sec = await _find_section_by_name(sess, ".got")
            if not got_sec:
                raise GDBError(
                    "no .got/.got.plt section found in loaded binary; "
                    "this is expected for statically linked or PE binaries"
                )
            try:
                start = got_sec.get("addr", "")
                end = got_sec.get("endaddr", "")
                # Compute size from addresses.
                start_int = int(start, 16)
                end_int = int(end, 16)
                size = end_int - start_int
                if size <= 0 or size > 65536:
                    raise GDBError(f".got section size {size} looks invalid")
                # Read the GOT contents.
                rec = await sess.channel.command(
                    f"-data-read-memory-bytes {start} {size}"
                )
                mem = (rec.results.get("memory") or [{}])[0]
                contents = mem.get("contents", "")
                # Get pointer size.
                ptr_rec = await sess.channel.command(
                    '-data-evaluate-expression "sizeof(void*)"'
                )
                ptr_size = int(str(ptr_rec.results.get("value", "8")).strip())
                # Parse entries.
                entries: list[dict[str, Any]] = []
                for offset in range(0, len(contents), ptr_size * 2):
                    chunk = contents[offset:offset + ptr_size * 2]
                    if len(chunk) < ptr_size * 2:
                        break
                    raw_bytes = bytes.fromhex(chunk)
                    val = int.from_bytes(raw_bytes, byteorder="little")
                    entry_addr = hex(start_int + offset // 2)
                    entry: dict[str, Any] = {"addr": entry_addr, "value": hex(val)}
                    # Try to resolve symbol for non-zero entries.
                    if val != 0:
                        try:
                            sym_rec = await sess.channel.command(
                                f'-data-evaluate-expression "(void*){hex(val)}"'
                            )
                            sym_str = str(sym_rec.results.get("value", ""))
                            if "<" in sym_str:
                                entry["symbol"] = sym_str.split("<")[-1].rstrip(">")
                        except MIError:
                            pass
                    entries.append(entry)
                return ok(session_id=sess.id, got_section=got_sec.get("name"), entries=entries)
            except MIError as e:
                raise GDBError(f"failed to read GOT: {e}") from e
