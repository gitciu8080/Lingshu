"""Lifecycle tools: create/attach/core/remote/close/list."""

from __future__ import annotations

import asyncio
import os
from typing import Any, Optional

from ..errors import GDBError, ok
from ..manager import terminate_process
from ..mi.channel import MIError
from ..session import SessionType
from . import guarded


def _shell_quote(arg: str) -> str:
    if not arg or any(c.isspace() or c in '"\\' for c in arg):
        return '"' + arg.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return arg


def _normalize_remote_target(target: str) -> str:
    if target.startswith(("tcp:", "udp:")):
        return target
    # Serial ports pass through unchanged.
    if target.startswith("/dev/") or target.upper().startswith("COM"):
        return target
    if ":" not in target:
        # A bare hostname would be interpreted by GDB as a serial device.
        raise GDBError(
            f"remote target {target!r} looks like a host but has no port; "
            "use host:port (e.g. 192.168.1.10:2345) or a serial device "
            "(/dev/ttyUSB0, COM3)"
        )
    return f"tcp:{target}"


def register(mcp: Any, manager: Any, config: Any) -> None:

    @mcp.tool()
    @guarded("create_session")
    async def create_session(
        program: Optional[str] = None,
        args: Optional[list[str]] = None,
        gdb_path: Optional[str] = None,
        architecture: Optional[str] = None,
        cwd: Optional[str] = None,
        env: Optional[dict[str, str]] = None,
    ) -> dict[str, Any]:
        """Create a live debug session. Optionally load a program, set
        architecture (e.g. with gdb-multiarch) and inferior arguments/env.
        Returns the session_id used by every other tool."""
        gdb = gdb_path or config.gdb_path
        sess = await manager.create_channel_session(
            type=SessionType.LIVE,
            target=program or "(no program loaded)",
            gdb_path=gdb,
            cwd=cwd,
        )
        try:
            if architecture:
                await sess.channel.command(f"-gdb-set architecture {architecture}")
            if program:
                await sess.channel.command(f"-file-exec-and-symbols {_shell_quote(program)}")
            if args:
                await sess.channel.command("-exec-arguments " + " ".join(_shell_quote(a) for a in args))
            for key, value in (env or {}).items():
                await sess.channel.command(f"-gdb-set environment {key}={value}")
        except MIError as e:
            await manager.close(sess.id)
            raise GDBError(str(e)) from e
        return ok(**sess.info())

    @mcp.tool()
    @guarded("attach")
    async def attach(
        pid: int,
        program: Optional[str] = None,
        gdb_path: Optional[str] = None,
    ) -> dict[str, Any]:
        """Attach to a running process by PID. `program` (optional) loads its
        symbols first. The process is detached (not killed) when the session
        closes."""
        gdb = gdb_path or config.gdb_path
        sess = await manager.create_channel_session(
            type=SessionType.LIVE, target=f"pid {pid}", gdb_path=gdb
        )
        try:
            if program:
                await sess.channel.command(f"-file-exec-and-symbols {_shell_quote(program)}")
            await sess.channel.command(f"-target-attach {pid}", timeout=30)
        except MIError as e:
            await manager.close(sess.id)
            raise GDBError(f"attach failed: {e}") from e
        from ..session import SessionState

        sess.attached_pid = pid
        sess.state = SessionState.STOPPED
        sess.inferior_started = True
        return ok(**sess.info())

    @mcp.tool()
    @guarded("load_core")
    async def load_core(
        executable: str,
        core: str,
        gdb_path: Optional[str] = None,
    ) -> dict[str, Any]:
        """Open a core dump for post-mortem inspection. Core sessions are
        read-only: execution tools are rejected, inspection tools work."""
        gdb = gdb_path or config.gdb_path
        sess = await manager.create_channel_session(
            type=SessionType.CORE, target=f"{executable} + {core}", gdb_path=gdb
        )
        try:
            await sess.channel.command(f"-file-exec-and-symbols {_shell_quote(executable)}")
            await sess.channel.command(f"-target-core {_shell_quote(core)}")
        except MIError as e:
            await manager.close(sess.id)
            raise GDBError(f"loading core failed: {e}") from e
        from ..session import SessionState
        sess.state = SessionState.STOPPED
        return ok(**sess.info())

    @mcp.tool()
    @guarded("connect_target")
    async def connect_target(
        target: str,
        gdb_path: Optional[str] = None,
        program: Optional[str] = None,
        architecture: Optional[str] = None,
        managed_gdbserver: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Connect to a remote target via `target remote` (TCP "host:port" or
        serial "COM3" / "/dev/ttyUSB0"). `managed_gdbserver` (optional) first
        launches a local gdbserver: {"path": "gdbserver", "program": "...",
        "args": [...], "host": "127.0.0.1", "port": 2345}. Remote sessions
        cannot use run — use continue instead."""
        gdb = gdb_path or config.gdb_path
        gs_proc: Optional[asyncio.subprocess.Process] = None
        connect_str = _normalize_remote_target(target)
        if managed_gdbserver:
            gs_path = managed_gdbserver.get("path", "gdbserver")
            gs_program = managed_gdbserver.get("program")
            gs_args = managed_gdbserver.get("args", [])
            gs_port = int(managed_gdbserver.get("port", 2345))
            gs_host = managed_gdbserver.get("host", "127.0.0.1")
            if not gs_program:
                raise GDBError("managed_gdbserver requires a 'program' field")
            argv = [gs_path, f":{gs_port}", gs_program, *gs_args]
            try:
                gs_proc = await asyncio.create_subprocess_exec(
                    *argv,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                )
            except FileNotFoundError as e:
                raise GDBError(f"gdbserver executable not found: {gs_path!r}") from e
            await asyncio.sleep(0.5)
            if gs_proc.returncode is not None:
                raise GDBError(f"gdbserver exited immediately with code {gs_proc.returncode}")
            connect_str = f"tcp:{gs_host}:{gs_port}"

        try:
            sess = await manager.create_channel_session(
                type=SessionType.REMOTE, target=connect_str, gdb_path=gdb
            )
        except Exception:
            # Don't leak an already-running managed gdbserver.
            if gs_proc is not None:
                await terminate_process(gs_proc)
            raise
        sess.gdbserver_proc = gs_proc
        try:
            if architecture:
                await sess.channel.command(f"-gdb-set architecture {architecture}")
            if program:
                await sess.channel.command(f"-file-exec-and-symbols {_shell_quote(program)}")
            await sess.channel.command(f"-target-select remote {connect_str}", timeout=30)
        except MIError as e:
            await manager.close(sess.id)
            raise GDBError(f"connect failed: {e}") from e
        from ..session import SessionState
        sess.state = SessionState.STOPPED
        sess.inferior_started = True
        return ok(**sess.info())

    @mcp.tool()
    @guarded("close_session")
    async def close_session(session_id: str) -> dict[str, Any]:
        """Close a session: detach (if attached), kill the gdb process and
        terminate any managed gdbserver."""
        await manager.close(session_id)
        return ok(closed=session_id)

    @mcp.tool()
    @guarded("list_sessions")
    async def list_sessions() -> dict[str, Any]:
        """List all sessions with type, target, state and idle time."""
        return ok(sessions=manager.list())
