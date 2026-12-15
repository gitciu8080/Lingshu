"""Reverse-execution tools. Work in rr-replay sessions, and in live sessions
fall back to GDB's built-in `record full` when the target supports it."""

from __future__ import annotations

from typing import Any, Optional

from ..errors import GDBError, InvalidState
from ..mi.channel import MIError
from ..session import Session, SessionState, SessionType
from . import guarded
from .execution import _exec

_RECORD_UNSUPPORTED_HINT = (
    "reverse execution needs an rr replay session (start_replay_session) or a "
    "target supporting 'record full'; this target rejected it"
)


async def _ensure_recording(sess: Session) -> None:
    """Make sure reverse execution is possible for this session."""
    if sess.reverse_enabled:
        return
    if sess.type == SessionType.RR_REPLAY:
        sess.reverse_enabled = True
        return
    if sess.type != SessionType.LIVE:
        raise InvalidState("reverse execution is only available for live or rr-replay sessions")
    if not sess.inferior_started:
        raise InvalidState("start the inferior first (run), then reverse execution can record from here")
    try:
        await sess.channel.command('-interpreter-exec console "record full"')
    except MIError as e:
        raise InvalidState(f"{_RECORD_UNSUPPORTED_HINT}: {e}") from e
    sess.reverse_enabled = True
    sess.record_fallback = True


def register(mcp: Any, manager: Any, config: Any) -> None:
    default_timeout = config.exec_timeout

    async def _reverse(session_id: str, mi_cmd: str, timeout: Optional[int]) -> dict[str, Any]:
        sess = manager.get(session_id)
        if sess.state == SessionState.RUNNING:
            raise InvalidState("inferior is running; interrupt first")
        try:
            await _ensure_recording(sess)
        except GDBError:
            raise
        return await _exec(sess, mi_cmd, timeout or default_timeout)

    @mcp.tool()
    @guarded("reverse_continue")
    async def reverse_continue(session_id: str, timeout: Optional[int] = None) -> dict[str, Any]:
        """Continue backwards until a breakpoint or the start of the recording."""
        return await _reverse(session_id, "-exec-continue --reverse", timeout)

    @mcp.tool()
    @guarded("reverse_step")
    async def reverse_step(session_id: str, timeout: Optional[int] = None) -> dict[str, Any]:
        """Step backwards one source line, entering called functions."""
        return await _reverse(session_id, "-exec-step --reverse", timeout)

    @mcp.tool()
    @guarded("reverse_next")
    async def reverse_next(session_id: str, timeout: Optional[int] = None) -> dict[str, Any]:
        """Step backwards one source line, stepping over calls."""
        return await _reverse(session_id, "-exec-next --reverse", timeout)

    @mcp.tool()
    @guarded("reverse_finish")
    async def reverse_finish(session_id: str, timeout: Optional[int] = None) -> dict[str, Any]:
        """Run backwards to the caller of the current function."""
        return await _reverse(session_id, "-exec-finish --reverse", timeout)
