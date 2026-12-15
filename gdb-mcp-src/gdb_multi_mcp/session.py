"""Debug session state."""

from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from .mi.channel import MIChannel


class SessionType(str, Enum):
    LIVE = "live"
    RR_REPLAY = "rr-replay"
    CORE = "core"
    REMOTE = "remote"


class SessionState(str, Enum):
    IDLE = "idle"  # gdb up, no inferior or inferior not running
    RUNNING = "running"  # inferior executing
    STOPPED = "stopped"  # inferior stopped (breakpoint/signal/step/...)
    EXITED = "exited"  # inferior terminated
    CLOSED = "closed"


@dataclass
class Session:
    type: SessionType
    target: str  # human description: program path, pid, host:port, core file, trace dir
    channel: MIChannel
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    state: SessionState = SessionState.IDLE
    created_at: float = field(default_factory=time.monotonic)
    last_active: float = field(default_factory=time.monotonic)
    attached_pid: Optional[int] = None
    inferior_started: bool = False
    reverse_enabled: bool = False  # rr replay or gdb record active
    record_fallback: bool = False  # using gdb built-in record instead of rr
    gdbserver_proc: Optional[asyncio.subprocess.Process] = None
    exec_stats: dict[str, int] = field(default_factory=lambda: {"commands": 0, "execs": 0})

    def touch(self) -> None:
        self.last_active = time.monotonic()

    @property
    def idle_seconds(self) -> float:
        return time.monotonic() - self.last_active

    def info(self) -> dict[str, Any]:
        return {
            "session_id": self.id,
            "type": self.type.value,
            "target": self.target,
            "state": self.state.value,
            "idle_seconds": round(self.idle_seconds, 1),
            "gdb_alive": self.channel.alive,
            "reverse_enabled": self.reverse_enabled,
        }
