"""Enhanced context dashboard tools (pwndbg-style stop display)."""

from __future__ import annotations

from typing import Any, Optional

from ..context import (
    get_backtrace,
    get_locals,
    get_near_pc,
    get_registers_compact,
    get_source_lines,
    get_stack_view,
    get_threads_compact,
    snapshot,
    stop_info,
)
from ..errors import InvalidState, ok
from ..session import SessionState
from . import guarded

_ALL_SECTIONS = ["registers", "stack", "code", "threads", "backtrace", "locals", "source"]


def _require_stopped(sess, *, allow_exited: bool = False) -> None:
    if sess.state == SessionState.RUNNING:
        raise InvalidState("inferior is running; interrupt first")
    if sess.state == SessionState.EXITED and not allow_exited:
        raise InvalidState("inferior has exited; restart or close the session")
    if sess.state == SessionState.IDLE:
        raise InvalidState("no inferior is running; start the program first")


def register(mcp: Any, manager: Any, config: Any) -> None:

    @mcp.tool()
    @guarded("dashboard")
    async def dashboard(
        session_id: str,
        sections: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        """Full pwndbg-style context dashboard. Returns a one-shot view of
        the debugging state including registers, stack, disassembly around PC,
        source code, threads, backtrace and local variables. Use `sections`
        to limit output (e.g. ["registers", "code"]).

        Sections: registers, stack, code, source, threads, backtrace, locals."""
        sess = manager.get(session_id)
        _require_stopped(sess, allow_exited=True)
        async with sess.lock:
            sess.touch()
            wanted = sections if sections is not None else _ALL_SECTIONS
            result: dict[str, Any] = ok(
                session_id=sess.id,
                state=sess.state.value,
                stop=sess.channel.last_stop or {},
            )

            # Current frame info (always included).
            try:
                ctx = await snapshot(sess.channel, stop=sess.channel.last_stop or {}, max_frames=3)
                result["frame"] = ctx.get("frame")
            except Exception:
                result["frame"] = None

            if "registers" in wanted:
                result["registers"] = await get_registers_compact(sess.channel)

            if "stack" in wanted:
                stack = await get_stack_view(sess.channel, count=8)
                result["stack"] = stack

            if "code" in wanted:
                code = await get_near_pc(sess.channel, before=3, after=7)
                result["code"] = code

            if "source" in wanted:
                source = await get_source_lines(sess.channel, window=5)
                result["source"] = source

            if "threads" in wanted:
                threads = await get_threads_compact(sess.channel)
                result["threads"] = threads

            if "backtrace" in wanted:
                try:
                    result["backtrace"] = await get_backtrace(sess.channel, max_frames=15)
                except Exception:
                    result["backtrace"] = []

            if "locals" in wanted:
                try:
                    result["locals"] = await get_locals(sess.channel)
                except Exception:
                    result["locals"] = {}

            return result

    @mcp.tool()
    @guarded("stack_view")
    async def stack_view(
        session_id: str,
        count: int = 16,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Display stack contents starting from $sp + offset. Each entry shows
        the address, value and (when resolvable) the target symbol. Like
        pwndbg's `stack`/`telescope $sp`."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            sv = await get_stack_view(sess.channel, count=count, offset=offset)
            return ok(session_id=sess.id, **sv)

    @mcp.tool()
    @guarded("source_context")
    async def source_context(
        session_id: str,
        lines: int = 10,
    ) -> dict[str, Any]:
        """Show source code around the current execution point with the current
        line marked. Like pwndbg's source display on each stop."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            src = await get_source_lines(sess.channel, window=lines)
            return ok(session_id=sess.id, **src)

    @mcp.tool()
    @guarded("near_pc")
    async def near_pc(
        session_id: str,
        before: int = 5,
        after: int = 10,
    ) -> dict[str, Any]:
        """Disassemble instructions around the current PC with the current
        instruction marked. Like pwndbg's code section on each stop."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            code = await get_near_pc(sess.channel, before=before, after=after)
            return ok(session_id=sess.id, **code)
