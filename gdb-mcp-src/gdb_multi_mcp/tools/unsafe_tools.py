"""Escape-hatch tools. Registered ONLY when unsafe mode is enabled."""

from __future__ import annotations

from typing import Any, Optional

from ..errors import InvalidState, ok
from ..session import SessionState
from . import guarded


def _require_stopped(sess) -> None:
    if sess.state == SessionState.RUNNING:
        raise InvalidState("inferior is running; interrupt first")


async def _raw(sess, command: str, timeout: float) -> dict[str, Any]:
    """Run one raw command. MI commands (starting with '-') go straight to the
    channel; anything else is routed through the console interpreter and the
    verbatim console output is returned."""
    if command.lstrip().startswith("-"):
        rec = await sess.channel.command(command, timeout=timeout)
        return {"interpreter": "mi", "class": rec.cls, "results": rec.results}
    await sess.channel.command(f'-interpreter-exec console "{_esc(command)}"', timeout=timeout)
    output = "".join(_drain_console(sess))
    return {"interpreter": "console", "output": output}


def _drain_console(sess) -> list[str]:
    out = list(sess.channel.console_buffer)
    sess.channel.console_buffer.clear()
    return out


def _esc(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def register(mcp: Any, manager: Any, config: Any) -> None:

    @mcp.tool()
    @guarded("exec_raw_command")
    async def exec_raw_command(session_id: str, command: str, timeout: int = 30) -> dict[str, Any]:
        """UNSAFE: run a raw GDB/MI command (starts with '-') or a CLI command
        (routed through the console interpreter, output returned verbatim).
        No safety checks are applied."""
        sess = manager.get(session_id)
        async with sess.lock:
            sess.touch()
            result = await _raw(sess, command, timeout)
            return ok(session_id=sess.id, **result)

    @mcp.tool()
    @guarded("batch_commands")
    async def batch_commands(
        session_id: str,
        commands: list[str],
        stop_on_error: bool = True,
        timeout: int = 30,
    ) -> dict[str, Any]:
        """UNSAFE: run several raw commands in sequence (same rules as
        exec_raw_command). Returns one result entry per command."""
        sess = manager.get(session_id)
        results: list[dict[str, Any]] = []
        async with sess.lock:
            sess.touch()
            for cmd in commands:
                try:
                    results.append({"command": cmd, "ok": True, **(await _raw(sess, cmd, timeout))})
                except Exception as e:
                    results.append({"command": cmd, "ok": False, "error": str(e)})
                    if stop_on_error:
                        break
            return ok(session_id=sess.id, results=results)

    @mcp.tool()
    @guarded("write_memory")
    async def write_memory(session_id: str, address: str, hex_bytes: str) -> dict[str, Any]:
        """UNSAFE: write bytes (hex string, e.g. "9090c3") at `address`."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            await sess.channel.command(f"-data-write-memory-bytes {address} {hex_bytes}")
            return ok(session_id=sess.id, address=address, written=len(hex_bytes) // 2)

    @mcp.tool()
    @guarded("inferior_call")
    async def inferior_call(session_id: str, expression: str) -> dict[str, Any]:
        """UNSAFE: evaluate an expression that calls a function in the
        inferior (e.g. "puts(buf)"). This executes code in the target."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            rec = await sess.channel.command(
                f'-data-evaluate-expression "{_esc(expression)}"', timeout=60
            )
            return ok(session_id=sess.id, value=rec.results.get("value"))
