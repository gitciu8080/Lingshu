"""Breakpoint tools."""

from __future__ import annotations

from typing import Any, Optional

from ..errors import ok
from . import guarded


def _compact_bkpt(bkpt: dict[str, Any]) -> dict[str, Any]:
    keys = ("number", "type", "addr", "func", "file", "fullname", "line", "cond", "enabled")
    return {k: bkpt[k] for k in keys if k in bkpt}


def register(mcp: Any, manager: Any, config: Any) -> None:

    @mcp.tool()
    @guarded("set_breakpoint")
    async def set_breakpoint(
        session_id: str,
        location: str,
        condition: Optional[str] = None,
        ignore_count: Optional[int] = None,
        temporary: bool = False,
        hardware: bool = False,
    ) -> dict[str, Any]:
        """Set a breakpoint. `location` is a function name ("main"),
        "file.c:42", or an address ("*0x401234")."""
        sess = manager.get(session_id)
        async with sess.lock:
            parts = ["-break-insert"]
            if temporary:
                parts.append("-t")
            if hardware:
                parts.append("-h")
            if condition:
                parts += ["-c", f'"{condition}"']
            if ignore_count is not None:
                parts += ["-i", str(ignore_count)]
            parts.append(location)
            rec = await sess.channel.command(" ".join(parts))
            sess.touch()
            bkpt = rec.results.get("bkpt") or {}
            return ok(breakpoint=_compact_bkpt(bkpt))

    @mcp.tool()
    @guarded("delete_breakpoint")
    async def delete_breakpoint(session_id: str, number: int) -> dict[str, Any]:
        """Delete a breakpoint by its number."""
        sess = manager.get(session_id)
        async with sess.lock:
            await sess.channel.command(f"-break-delete {number}")
            sess.touch()
            return ok(deleted=number)
