"""Execution-control tools. All block until the inferior stops (or timeout)."""

from __future__ import annotations

from typing import Any, Optional

from ..context import snapshot, stop_info
from ..errors import ExecTimeout, GDBError, InvalidState, ok
from ..mi.channel import MIError, MITimeout
from ..session import Session, SessionState, SessionType
from . import guarded
from .lifecycle import _shell_quote

_EXIT_REASONS = {"exited", "exited-normally", "exited-signalled"}


async def _exec(sess: Session, mi_cmd: str, timeout: float) -> dict[str, Any]:
    """Run an -exec-* command under the session lock and return the stop context."""
    if sess.type == SessionType.CORE:
        raise InvalidState("core sessions are post-mortem; execution is not possible")
    async with sess.lock:
        if sess.state == SessionState.RUNNING:
            # A previous execution tool timed out with the inferior still
            # running; sending another exec command now would desync the
            # session. interrupt is the only way back.
            raise InvalidState(
                "inferior is already running; call interrupt to regain control "
                "before issuing more execution commands"
            )
        sess.touch()
        sess.state = SessionState.RUNNING
        try:
            rec = await sess.channel.exec_command(mi_cmd, timeout=timeout)
        except MITimeout as e:
            raise ExecTimeout(
                f"{e}. The inferior is still running; call interrupt to regain control."
            ) from e
        except MIError as e:
            sess.state = SessionState.STOPPED
            raise GDBError(str(e)) from e
        stop = stop_info(rec.results) if rec.kind == "exec" else {"reason": rec.cls}
        sess.state = SessionState.EXITED if stop.get("reason") in _EXIT_REASONS else SessionState.STOPPED
        sess.touch()
        sess.exec_stats["execs"] += 1
        ctx = await snapshot(sess.channel, stop=stop)
        return ok(session_id=sess.id, state=sess.state.value, **ctx)


def register(mcp: Any, manager: Any, config: Any) -> None:
    default_timeout = config.exec_timeout

    @mcp.tool()
    @guarded("run")
    async def run(
        session_id: str,
        args: Optional[list[str]] = None,
        timeout: Optional[int] = None,
    ) -> dict[str, Any]:
        """Start (or restart) the inferior. Blocks until it stops (breakpoint,
        signal or exit) or `timeout` seconds pass. Not valid for remote or
        core sessions — remote targets must be started with continue."""
        sess = manager.get(session_id)
        if sess.type == SessionType.REMOTE:
            raise InvalidState(
                "run is not allowed on remote targets; the program is already "
                "loaded on the remote side — use continue instead"
            )
        if sess.type == SessionType.RR_REPLAY:
            raise InvalidState("rr replay sessions start at the end of the trace; use reverse_continue or continue")
        if args:
            quoted = " ".join(_shell_quote(a) for a in args)
            async with sess.lock:
                await sess.channel.command(f"-exec-arguments {quoted}")
        result = await _exec(sess, "-exec-run", timeout or default_timeout)
        if result.get("ok"):
            sess.inferior_started = True
        return result

    @mcp.tool(name="continue")
    @guarded("continue")
    async def continue_(session_id: str, timeout: Optional[int] = None) -> dict[str, Any]:
        """Resume execution until the next stop (breakpoint, signal, exit) or timeout."""
        sess = manager.get(session_id)
        return await _exec(sess, "-exec-continue", timeout or default_timeout)

    @mcp.tool()
    @guarded("step")
    async def step(session_id: str, timeout: Optional[int] = None) -> dict[str, Any]:
        """Single source-line step, entering called functions. Blocks until stopped."""
        sess = manager.get(session_id)
        return await _exec(sess, "-exec-step", timeout or default_timeout)

    @mcp.tool(name="next")
    @guarded("next")
    async def next_(session_id: str, timeout: Optional[int] = None) -> dict[str, Any]:
        """Single source-line step, stepping over calls. Blocks until stopped."""
        sess = manager.get(session_id)
        return await _exec(sess, "-exec-next", timeout or default_timeout)

    @mcp.tool()
    @guarded("finish")
    async def finish(session_id: str, timeout: Optional[int] = None) -> dict[str, Any]:
        """Run until the current function returns. Blocks until stopped."""
        sess = manager.get(session_id)
        return await _exec(sess, "-exec-finish", timeout or default_timeout)

    @mcp.tool()
    @guarded("interrupt")
    async def interrupt(session_id: str, timeout: int = 10) -> dict[str, Any]:
        """Send SIGINT-equivalent (-exec-interrupt) to a running inferior and
        wait for it to stop. Use this to recover a session after an execution
        tool timed out."""
        sess = manager.get(session_id)
        if sess.state != SessionState.RUNNING:
            raise InvalidState(
                f"inferior is not running (state: {sess.state.value}); nothing to interrupt"
            )
        sess.touch()
        try:
            rec = await sess.channel.interrupt(timeout=timeout)
        except MITimeout as e:
            raise ExecTimeout(str(e)) from e
        except MIError as e:
            raise GDBError(str(e)) from e
        sess.state = SessionState.STOPPED
        sess.touch()
        stop = stop_info(rec.results)
        ctx = await snapshot(sess.channel, stop=stop)
        return ok(session_id=sess.id, state=sess.state.value, **ctx)
