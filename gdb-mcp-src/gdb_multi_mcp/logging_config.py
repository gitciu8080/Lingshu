"""Structured JSON-line logging. Never writes to stdout (stdio transport owns it)."""

from __future__ import annotations

import json
import logging
import sys
import time
from typing import Any, Optional

TOOL_LOG = logging.getLogger("gdb_multi_mcp.tools")


class _JSONFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": round(record.created, 3),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        for key, value in getattr(record, "fields", {}).items():
            payload[key] = value
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


def setup_logging(level: str = "INFO", log_file: Optional[str] = None) -> None:
    handler: logging.Handler
    if log_file:
        handler = logging.FileHandler(log_file, encoding="utf-8")
    else:
        handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_JSONFormatter())
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(getattr(logging, level.upper(), logging.INFO))


def log_tool_call(
    tool: str,
    *,
    session_id: Optional[str] = None,
    duration_ms: float = 0.0,
    ok: bool = True,
    error_code: Optional[str] = None,
    **extra: Any,
) -> None:
    fields: dict[str, Any] = {
        "tool": tool,
        "duration_ms": round(duration_ms, 1),
        "ok": ok,
    }
    if session_id:
        fields["session_id"] = session_id
    if error_code:
        fields["error_code"] = error_code
    fields.update(extra)
    TOOL_LOG.info("tool call", extra={"fields": fields})


class tool_timer:
    def __init__(self) -> None:
        self.start = time.monotonic()

    @property
    def duration_ms(self) -> float:
        return (time.monotonic() - self.start) * 1000
