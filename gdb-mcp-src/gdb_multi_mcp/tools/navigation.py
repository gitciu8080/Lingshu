"""Frame and thread navigation tools (pwndbg-style: frame/thread switching)."""

from __future__ import annotations

from typing import Any

from ..context import snapshot
from ..errors import InvalidState, ok
from ..session import SessionState
from . import guarded


def _require_stopped(sess) -> None:
    if sess.state == SessionState.RUNNING:
        raise InvalidState("inferior is running; interrupt first")
    if sess.state == SessionState.EXITED:
        raise InvalidState("inferior has exited; restart or close the session")
    if sess.state == SessionState.IDLE:
        raise InvalidState("no inferior is running; start the program first")


def register(mcp: Any, manager: Any, config: Any) -> None:

    @mcp.tool()
    @guarded("select_frame")
    async def select_frame(session_id: str, level: int) -> dict[str, Any]:
        """Switch to the stack frame at `level` (0 = innermost). Returns the
        context of the selected frame. Equivalent to GDB's `frame N`."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            await sess.channel.command(f"-stack-select-frame {level}")
            ctx = await snapshot(sess.channel, stop=sess.channel.last_stop or {})
            return ok(session_id=sess.id, frame_level=level, **ctx)

    @mcp.tool()
    @guarded("select_thread")
    async def select_thread(session_id: str, thread_id: int) -> dict[str, Any]:
        """Switch to thread `thread_id` and return its current frame context.
        Equivalent to GDB's `thread N`."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            await sess.channel.command(f"-thread-select {thread_id}")
            ctx = await snapshot(sess.channel, stop=sess.channel.last_stop or {})
            return ok(session_id=sess.id, thread_id=thread_id, **ctx)

    @mcp.tool()
    @guarded("up_frame")
    async def up_frame(session_id: str, count: int = 1) -> dict[str, Any]:
        """Move `count` frames toward the caller (older frames). Returns the
        context of the new current frame. Equivalent to GDB's `up N`."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            await sess.channel.command(f'-interpreter-exec console "up {count}"')
            ctx = await snapshot(sess.channel, stop=sess.channel.last_stop or {})
            return ok(session_id=sess.id, direction="up", count=count, **ctx)

    @mcp.tool()
    @guarded("down_frame")
    async def down_frame(session_id: str, count: int = 1) -> dict[str, Any]:
        """Move `count` frames toward the callee (newer frames). Returns the
        context of the new current frame. Equivalent to GDB's `down N`."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            await sess.channel.command(f'-interpreter-exec console "down {count}"')
            ctx = await snapshot(sess.channel, stop=sess.channel.last_stop or {})
            return ok(session_id=sess.id, direction="down", count=count, **ctx)
