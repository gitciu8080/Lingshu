"""Async GDB/MI channel: owns one gdb process and speaks MI over its pipes."""

from __future__ import annotations

import asyncio
import collections
import logging
import time
from typing import Any, Awaitable, Callable, Deque, Optional

from .protocol import MIRecord, parse_record

log = logging.getLogger("gdb_multi_mcp.mi")


class MIError(RuntimeError):
    """A command returned ^error (or otherwise failed at the MI level)."""

    def __init__(self, message: str, *, cls: str = "error", results: Optional[dict] = None):
        super().__init__(message)
        self.cls = cls
        self.results = results or {}


class MITimeout(TimeoutError):
    """An exec-class command did not reach *stopped within the deadline.

    The inferior is still running; the session can be recovered with
    interrupt().
    """


class MIClosed(RuntimeError):
    pass


EventCallback = Callable[[MIRecord], None]

_INIT_COMMANDS = (
    "-gdb-set mi-async on",
    "-gdb-set confirm off",
    "-gdb-set pagination off",
    "-gdb-set non-stop off",
    "-gdb-set print pretty off",
)


class MIChannel:
    """One gdb subprocess driven over ``gdb -i=mi2``."""

    def __init__(
        self,
        gdb_path: str = "gdb",
        *,
        extra_args: Optional[list[str]] = None,
        cwd: Optional[str] = None,
        env: Optional[dict[str, str]] = None,
        console_buffer_size: int = 200,
    ):
        self.gdb_path = gdb_path
        self.extra_args = list(extra_args or [])
        self.cwd = cwd
        self.env = env
        self.proc: Optional[asyncio.subprocess.Process] = None
        self.features: list[str] = []

        self._token = 0
        self._pending: dict[int, asyncio.Future[MIRecord]] = {}
        self._stopped_waiters: list[asyncio.Future[MIRecord]] = []
        self._listeners: list[EventCallback] = []
        self._write_lock = asyncio.Lock()
        self._reader_task: Optional[asyncio.Task] = None
        self.console_buffer: Deque[str] = collections.deque(maxlen=console_buffer_size)
        self.command_count = 0
        self.last_stop: Optional[dict[str, Any]] = None
        self.started_at = time.monotonic()

    # ------------------------------------------------------------------ #
    # lifecycle
    # ------------------------------------------------------------------ #

    async def start(self) -> None:
        argv = [self.gdb_path, "-i=mi2", "--nx", "--quiet", *self.extra_args]
        log.debug("spawning gdb: %r (cwd=%s)", argv, self.cwd)
        try:
            self.proc = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                cwd=self.cwd,
                env=self.env,
            )
        except FileNotFoundError as e:
            raise MIError(f"gdb executable not found: {self.gdb_path!r}") from e
        self._reader_task = asyncio.create_task(self._reader(), name=f"mi-reader-{id(self):x}")
        for cmd in _INIT_COMMANDS:
            try:
                await self.command(cmd, timeout=15)
            except MIError as e:
                # Some builds lack a setting (e.g. non-stop); not fatal.
                log.debug("init command %r failed (ignored): %s", cmd, e)
        try:
            rec = await self.command("-list-features", timeout=15)
            self.features = list(rec.results.get("features") or [])
        except MIError:
            self.features = []

    async def close(self) -> None:
        if self.proc is None:
            return
        try:
            if self.proc.returncode is None:
                try:
                    await self.command("-gdb-exit", timeout=5)
                except Exception:
                    pass
                try:
                    await asyncio.wait_for(self.proc.wait(), timeout=3)
                except asyncio.TimeoutError:
                    self.proc.kill()
                    await asyncio.wait_for(self.proc.wait(), timeout=5)
        finally:
            if self._reader_task:
                self._reader_task.cancel()
            self.proc = None

    @property
    def alive(self) -> bool:
        return self.proc is not None and self.proc.returncode is None

    # ------------------------------------------------------------------ #
    # command dispatch
    # ------------------------------------------------------------------ #

    def _next_token(self) -> int:
        self._token += 1
        return self._token

    async def _send(self, text: str) -> int:
        if not self.alive or self.proc.stdin is None:
            raise MIClosed("gdb process is not running")
        token = self._next_token()
        line = f"{token}{text}\n".encode()
        async with self._write_lock:
            self.proc.stdin.write(line)
            try:
                await self.proc.stdin.drain()
            except (BrokenPipeError, ConnectionResetError) as e:
                raise MIClosed("gdb stdin closed") from e
        self.command_count += 1
        log.debug("mi >> %s", line.decode().rstrip())
        return token

    async def command(self, cmd: str, timeout: float = 30) -> MIRecord:
        """Send an MI command and await its result record (^done/^error/...)."""
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[MIRecord] = loop.create_future()
        token = await self._send(cmd)
        self._pending[token] = fut
        try:
            rec = await asyncio.wait_for(asyncio.shield(fut), timeout=timeout)
        except asyncio.TimeoutError:
            self._pending.pop(token, None)
            raise MITimeout(f"no result for {cmd!r} within {timeout}s")
        if rec.cls == "error":
            raise MIError(
                str(rec.results.get("msg", "unknown MI error")),
                results=rec.results,
            )
        return rec

    async def exec_command(self, cmd: str, timeout: float = 60) -> MIRecord:
        """Send an -exec-* command and block until the inferior stops.

        Returns the ``*stopped`` record (or the immediate result record if the
        command completed synchronously, e.g. ``^exit``). Raises MITimeout if
        the deadline passes with the inferior still running.
        """
        loop = asyncio.get_running_loop()
        stopped_fut: asyncio.Future[MIRecord] = loop.create_future()
        self._stopped_waiters.append(stopped_fut)
        try:
            rec = await self.command(cmd, timeout=timeout)
            if rec.cls != "running":
                # Completed synchronously (e.g. nothing to run).
                return rec
            return await asyncio.wait_for(asyncio.shield(stopped_fut), timeout=timeout)
        except asyncio.TimeoutError:
            # Race: *stopped may have been dispatched at the exact moment the
            # deadline fired. The shield keeps stopped_fut alive, so prefer
            # its result over reporting a spurious timeout.
            if stopped_fut.done():
                return stopped_fut.result()
            raise MITimeout(f"inferior did not stop within {timeout}s after {cmd!r}")
        finally:
            if stopped_fut in self._stopped_waiters:
                self._stopped_waiters.remove(stopped_fut)

    async def interrupt(self, timeout: float = 10) -> MIRecord:
        """Interrupt a running inferior (-exec-interrupt) and wait for the stop."""
        loop = asyncio.get_running_loop()
        stopped_fut: asyncio.Future[MIRecord] = loop.create_future()
        self._stopped_waiters.append(stopped_fut)
        try:
            await self.command("-exec-interrupt", timeout=timeout)
            return await asyncio.wait_for(asyncio.shield(stopped_fut), timeout=timeout)
        except asyncio.TimeoutError:
            # Same stop-vs-deadline race as exec_command.
            if stopped_fut.done():
                return stopped_fut.result()
            raise MITimeout("inferior did not stop after interrupt")
        finally:
            if stopped_fut in self._stopped_waiters:
                self._stopped_waiters.remove(stopped_fut)

    # ------------------------------------------------------------------ #
    # events
    # ------------------------------------------------------------------ #

    def add_listener(self, cb: EventCallback) -> None:
        self._listeners.append(cb)

    def remove_listener(self, cb: EventCallback) -> None:
        if cb in self._listeners:
            self._listeners.remove(cb)

    def _dispatch(self, rec: MIRecord) -> None:
        log.debug("mi << %s", rec)
        if rec.kind == "result" and rec.token is not None:
            fut = self._pending.pop(rec.token, None)
            if fut is not None and not fut.done():
                fut.set_result(rec)
        if rec.kind == "exec" and rec.cls == "stopped":
            self.last_stop = rec.results
            for fut in list(self._stopped_waiters):
                if not fut.done():
                    fut.set_result(rec)
            self._stopped_waiters.clear()
        if rec.kind in ("console", "target", "log") and rec.stream:
            self.console_buffer.append(rec.stream)
        for cb in list(self._listeners):
            try:
                cb(rec)
            except Exception:
                log.exception("MI event listener failed")

    async def _reader(self) -> None:
        assert self.proc is not None and self.proc.stdout is not None
        try:
            while True:
                line = await self.proc.stdout.readline()
                if not line:
                    break
                try:
                    text = line.decode("utf-8", errors="replace")
                    rec = parse_record(text)
                except Exception:
                    log.warning("unparseable MI line: %r", line)
                    continue
                if rec is not None and rec.kind != "prompt":
                    self._dispatch(rec)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("MI reader crashed")
        finally:
            # Channel died: fail everything outstanding.
            err = MIClosed("gdb output stream ended")
            for fut in list(self._pending.values()):
                if not fut.done():
                    fut.set_exception(err)
            self._pending.clear()
            for fut in self._stopped_waiters:
                if not fut.done():
                    fut.set_exception(err)
            self._stopped_waiters.clear()
