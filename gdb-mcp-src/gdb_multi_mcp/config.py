"""Server configuration: CLI flags + GDB_MCP_* environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Optional

ENV_PREFIX = "GDB_MCP_"


def _env_bool(name: str, default: bool) -> bool:
    v = os.environ.get(ENV_PREFIX + name)
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int) -> int:
    v = os.environ.get(ENV_PREFIX + name)
    if v is None:
        return default
    try:
        return int(v)
    except ValueError:
        return default


@dataclass
class Config:
    transport: str = "stdio"  # stdio | http
    host: str = "127.0.0.1"
    port: int = 8000
    unsafe: bool = False
    idle_timeout: int = 300  # seconds; sessions idle longer are reaped
    exec_timeout: int = 60  # seconds; default deadline for exec-class tools
    gdb_path: str = "gdb"
    log_level: str = "INFO"
    log_file: Optional[str] = None
    extra_gdb_args: list[str] = field(default_factory=list)

    @classmethod
    def from_env(cls) -> "Config":
        return cls(
            transport=os.environ.get(ENV_PREFIX + "TRANSPORT", "stdio"),
            host=os.environ.get(ENV_PREFIX + "HOST", "127.0.0.1"),
            port=_env_int("PORT", 8000),
            unsafe=_env_bool("UNSAFE", False),
            idle_timeout=_env_int("IDLE_TIMEOUT", 300),
            exec_timeout=_env_int("EXEC_TIMEOUT", 60),
            gdb_path=os.environ.get(ENV_PREFIX + "GDB_PATH", "gdb"),
            log_level=os.environ.get(ENV_PREFIX + "LOG_LEVEL", "INFO"),
            log_file=os.environ.get(ENV_PREFIX + "LOG_FILE") or None,
        )
