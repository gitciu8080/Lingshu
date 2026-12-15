"""Watchpoint and catchpoint tools (pwndbg-style data breakpoints)."""

from __future__ import annotations

from typing import Any

from ..errors import GDBError, ok
from ..mi.channel import MIError
from . import guarded

_WATCH_TYPES = {"write": "", "read": "-r", "readwrite": "-a", "access": "-a"}

_VALID_CATCH_EVENTS = frozenset({
    "throw", "catch", "syscall", "exec", "fork", "vfork",
    "load", "unload", "signal", "library", "exception",
})


def _compact_wpt(wpt: dict[str, Any]) -> dict[str, Any]:
    keys = ("number", "exp", "type")
    return {k: wpt[k] for k in keys if k in wpt}


def register(mcp: Any, manager: Any, config: Any) -> None:

    @mcp.tool()
    @guarded("set_watchpoint")
    async def set_watchpoint(
        session_id: str,
        expression: str,
        type: str = "write",
    ) -> dict[str, Any]:
        """Set a watchpoint on an expression. `type` can be "write" (default),
        "read", "readwrite"/"access". Equivalent to GDB's watch/rwatch/awatch.
        The inferior stops when the watched memory is accessed."""
        sess = manager.get(session_id)
        flag = _WATCH_TYPES.get(type)
        if flag is None:
            raise GDBError(
                f"unknown watchpoint type {type!r}; "
                "expected one of: write, read, readwrite, access"
            )
        async with sess.lock:
            sess.touch()
            parts = ["-break-watch"]
            if flag:
                parts.append(flag)
            parts.append(expression)
            rec = await sess.channel.command(" ".join(parts))
            wpt = rec.results.get("wpt") or {}
            return ok(session_id=sess.id, watchpoint=_compact_wpt(wpt))

    @mcp.tool()
    @guarded("delete_watchpoint")
    async def delete_watchpoint(session_id: str, number: int) -> dict[str, Any]:
        """Delete a watchpoint (or any breakpoint) by its number."""
        sess = manager.get(session_id)
        async with sess.lock:
            sess.touch()
            await sess.channel.command(f"-break-delete {number}")
            return ok(session_id=sess.id, deleted=number)

    @mcp.tool()
    @guarded("set_catchpoint")
    async def set_catchpoint(
        session_id: str,
        event: str,
        temporary: bool = False,
    ) -> dict[str, Any]:
        """Set a catchpoint that stops the inferior on a specific event.
        Events: "throw", "catch", "syscall", "exec", "fork", "vfork",
        "load", "unload", "signal", "library". Equivalent to GDB's catch/tcatch.
        After setting, use -break-list to see all breakpoints including catchpoints."""
        sess = manager.get(session_id)
        # Validate event to prevent command injection via console exec.
        event_lower = event.strip().lower()
        if event_lower not in _VALID_CATCH_EVENTS:
            raise GDBError(
                f"unknown catchpoint event {event!r}; "
                f"expected one of: {', '.join(sorted(_VALID_CATCH_EVENTS))}"
            )
        async with sess.lock:
            sess.touch()
            # MI has no native catchpoint command; route through console.
            cmd = "tcatch" if temporary else "catch"
            await sess.channel.command(
                f'-interpreter-exec console "{cmd} {event_lower}"'
            )
            # Retrieve the newly-created breakpoint via -break-list.
            rec = await sess.channel.command("-break-list")
            table = rec.results.get("BreakpointTable") or {}
            bps = table.get("body") or []
            if isinstance(bps, dict):
                bps = bps.get("bkpt") or []
            if not isinstance(bps, list):
                bps = []
            # Find the most recently added catchpoint matching the event.
            match = None
            for bp in bps:
                if isinstance(bp, dict):
                    what = str(bp.get("what", ""))
                    bp_type = str(bp.get("type", ""))
                    if "catchpoint" in bp_type or event in what:
                        match = bp
            if match:
                return ok(session_id=sess.id, catchpoint=_compact_wpt(match))
            # Fallback: return the full list for the user to inspect.
            return ok(
                session_id=sess.id,
                catchpoint={"event": event, "temporary": temporary},
                note="catchpoint set but number not parsed from output",
                all_breakpoints=bps,
            )

    @mcp.tool()
    @guarded("list_breakpoints")
    async def list_breakpoints(session_id: str) -> dict[str, Any]:
        """List all breakpoints, watchpoints and catchpoints. Equivalent to
        GDB's `info breakpoints`."""
        sess = manager.get(session_id)
        async with sess.lock:
            sess.touch()
            rec = await sess.channel.command("-break-list")
            table = rec.results.get("BreakpointTable") or {}
            body = table.get("body") or []
            # The parser collapses repeated keys: body=[bkpt={...},bkpt={...}]
            # becomes {"bkpt": [{...}, {...}]}; unwrap it.
            if isinstance(body, dict):
                body = body.get("bkpt") or []
            if not isinstance(body, list):
                body = []
            compact = [
                {
                    k: bp[k]
                    for k in ("number", "type", "disp", "enabled", "addr", "func",
                              "file", "line", "what", "times", "cond", "ignore")
                    if k in bp
                }
                for bp in body
                if isinstance(bp, dict)
            ]
            return ok(session_id=sess.id, breakpoints=compact)
