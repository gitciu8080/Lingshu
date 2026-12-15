"""rr (record & replay) tools."""

from __future__ import annotations

import asyncio
import re
import shutil
import socket
from typing import Any, Optional

from ..errors import GDBError, ok
from ..manager import terminate_process
from ..session import SessionState, SessionType
from . import guarded

_TRACE_RE = re.compile(r"trace directory [`'\"]([^'\"]+)['\"]")

_DRAIN_TASKS: set[asyncio.Task] = set()


def _rr_available(path: str = "rr") -> bool:
    return shutil.which(path) is not None


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def _drain_stderr(stream: Optional[asyncio.StreamReader], limit: int = 65536) -> bytes:
    """Consume a child's stderr in the background so it never blocks on a
    full pipe; keep only the tail for diagnostics."""
    if stream is None:
        return b""
    buf = bytearray()
    while True:
        chunk = await stream.read(8192)
        if not chunk:
            break
        buf += chunk
        if len(buf) > limit:
            del buf[:-limit]
    return bytes(buf)


def _spawn_drain(stream: Optional[asyncio.StreamReader]) -> asyncio.Task:
    task = asyncio.create_task(_drain_stderr(stream), name="rr-stderr-drain")
    _DRAIN_TASKS.add(task)
    task.add_done_callback(_DRAIN_TASKS.discard)
    return task


def register(mcp: Any, manager: Any, config: Any) -> None:

    @mcp.tool()
    @guarded("rr_record")
    async def rr_record(
        program: str,
        args: Optional[list[str]] = None,
        cwd: Optional[str] = None,
        rr_path: str = "rr",
        timeout: int = 600,
    ) -> dict[str, Any]:
        """Record a program run with rr. Returns the trace directory for use
        with start_replay_session. Requires rr (Linux only)."""
        if not _rr_available(rr_path):
            raise GDBError(
                "rr is not installed or not on PATH; reverse debugging falls "
                "back to GDB's built-in record in live sessions"
            )
        argv = [rr_path, "record", program, *(args or [])]
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=cwd,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            raise GDBError(f"rr record did not finish within {timeout}s")
        output = (stdout + stderr).decode("utf-8", errors="replace")
        if proc.returncode != 0:
            raise GDBError(f"rr record failed (exit {proc.returncode})", detail=output[-2000:])
        match = _TRACE_RE.search(output)
        if not match:
            raise GDBError("could not find trace directory in rr output", detail=output[-2000:])
        return ok(trace_dir=match.group(1), program=program, args=args or [])

    @mcp.tool()
    @guarded("start_replay_session")
    async def start_replay_session(
        trace_dir: str,
        program: Optional[str] = None,
        rr_path: str = "rr",
        gdb_path: Optional[str] = None,
    ) -> dict[str, Any]:
        """Start an rr replay session for a recorded trace: launches
        `rr replay -s PORT` and connects our own MI-driven gdb to it via
        extended-remote. Supports all execution tools plus reverse_* tools.
        `program` should be the originally recorded binary (for symbols).
        Requires rr."""
        if not _rr_available(rr_path):
            raise GDBError("rr is not installed or not on PATH")
        gdb = gdb_path or config.gdb_path
        last_error: Optional[Exception] = None
        # Retry on a fresh port: the probed free port can be grabbed by
        # another process before rr binds it (TOCTOU).
        for _attempt in range(3):
            port = _free_port()
            rr_proc = await asyncio.create_subprocess_exec(
                rr_path, "replay", "-s", str(port), trace_dir,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )
            stderr_task = _spawn_drain(rr_proc.stderr)
            await asyncio.sleep(1.0)
            if rr_proc.returncode is not None:
                stderr = (await stderr_task).decode("utf-8", errors="replace")
                raise GDBError(
                    f"rr replay exited immediately (code {rr_proc.returncode})",
                    detail=stderr[-2000:],
                )
            try:
                sess = await manager.create_channel_session(
                    type=SessionType.RR_REPLAY, target=f"rr trace {trace_dir}", gdb_path=gdb
                )
            except Exception as e:
                # Don't leak the already-running rr replay process.
                await terminate_process(rr_proc)
                raise GDBError(f"connecting to rr replay failed: {e}") from e
            sess.gdbserver_proc = rr_proc  # reuse the managed-process cleanup path
            try:
                if program:
                    await sess.channel.command(f"-file-exec-and-symbols {program}")
                await sess.channel.command("-gdb-set sysroot /")
            except Exception as e:
                await manager.close(sess.id)
                raise GDBError(f"connecting to rr replay failed: {e}") from e
            try:
                await sess.channel.command(f"-target-select extended-remote 127.0.0.1:{port}", timeout=30)
            except Exception as e:
                await manager.close(sess.id)
                last_error = e
                continue
            sess.state = SessionState.STOPPED
            sess.inferior_started = True
            sess.reverse_enabled = True
            return ok(**sess.info())
        raise GDBError(f"connecting to rr replay failed: {last_error}")
