"""Session manager: owns all sessions and the idle reaper."""

from __future__ import annotations

import asyncio
import logging
from typing import Optional

from .errors import SessionNotFound
from .mi.channel import MIChannel
from .session import Session, SessionState, SessionType

log = logging.getLogger("gdb_multi_mcp.manager")


async def terminate_process(proc: asyncio.subprocess.Process, timeout: float = 5.0) -> None:
    """Terminate a child process and always reap it (kill on timeout), so no
    zombie is left behind."""
    if proc.returncode is not None:
        return
    try:
        proc.terminate()
    except Exception:
        pass
    try:
        await asyncio.wait_for(proc.wait(), timeout=timeout)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
        try:
            await asyncio.wait_for(proc.wait(), timeout=timeout)
        except Exception:
            pass


class SessionManager:
    def __init__(self, *, idle_timeout: int = 300, reaper_interval: int = 30):
        self.idle_timeout = idle_timeout
        self.reaper_interval = reaper_interval
        self._sessions: dict[str, Session] = {}
        self._reaper_task: Optional[asyncio.Task] = None
        self.reaped_count = 0

    # ------------------------------------------------------------------ #

    def start(self) -> None:
        if self._reaper_task is None:
            self._reaper_task = asyncio.create_task(self._reaper(), name="session-reaper")

    async def shutdown(self) -> None:
        if self._reaper_task:
            self._reaper_task.cancel()
            self._reaper_task = None
        for sid in list(self._sessions):
            await self.close(sid)

    # ------------------------------------------------------------------ #

    def add(self, session: Session) -> Session:
        self._sessions[session.id] = session
        log.info("session created", extra={"fields": {"session_id": session.id, "type": session.type.value}})
        return session

    def get(self, session_id: str) -> Session:
        sess = self._sessions.get(session_id)
        if sess is None or sess.state == SessionState.CLOSED:
            raise SessionNotFound(f"no such session: {session_id!r}")
        return sess

    def list(self) -> list[dict]:
        return [s.info() for s in self._sessions.values() if s.state != SessionState.CLOSED]

    @property
    def count(self) -> int:
        return len([s for s in self._sessions.values() if s.state != SessionState.CLOSED])

    async def close(self, session_id: str) -> None:
        sess = self._sessions.pop(session_id, None)
        if sess is None:
            raise SessionNotFound(f"no such session: {session_id!r}")
        sess.state = SessionState.CLOSED
        # Detach first so an attached process keeps running.
        if sess.attached_pid is not None and sess.channel.alive:
            try:
                await sess.channel.command("-target-detach", timeout=5)
            except Exception:
                pass
        if sess.gdbserver_proc is not None:
            await terminate_process(sess.gdbserver_proc)
            sess.gdbserver_proc = None
        await sess.channel.close()
        log.info("session closed", extra={"fields": {"session_id": session_id}})

    async def create_channel_session(
        self,
        *,
        type: SessionType,
        target: str,
        gdb_path: str,
        extra_args: Optional[list[str]] = None,
        cwd: Optional[str] = None,
        env: Optional[dict[str, str]] = None,
    ) -> Session:
        channel = MIChannel(gdb_path, extra_args=extra_args, cwd=cwd, env=env)
        try:
            await channel.start()
        except Exception:
            await channel.close()
            raise
        session = Session(type=type, target=target, channel=channel)
        return self.add(session)

    # ------------------------------------------------------------------ #

    async def _reaper(self) -> None:
        while True:
            await asyncio.sleep(self.reaper_interval)
            try:
                for sess in list(self._sessions.values()):
                    if sess.state == SessionState.CLOSED:
                        continue
                    if sess.idle_seconds > self.idle_timeout:
                        log.info(
                            "reaping idle session",
                            extra={"fields": {"session_id": sess.id, "idle": round(sess.idle_seconds)}},
                        )
                        try:
                            await self.close(sess.id)
                            self.reaped_count += 1
                        except Exception:
                            log.exception("failed to reap session %s", sess.id)
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("reaper iteration failed")
