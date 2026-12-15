"""Structured tool results: every MCP tool returns {ok, ...} instead of raising."""

from __future__ import annotations

from typing import Any, Optional


class ToolError(Exception):
    code = "ERROR"

    def __init__(self, message: str, *, detail: Optional[Any] = None, code: Optional[str] = None):
        super().__init__(message)
        if code:
            self.code = code
        self.message = message
        self.detail = detail


class SessionNotFound(ToolError):
    code = "SESSION_NOT_FOUND"


class SessionBusy(ToolError):
    code = "SESSION_BUSY"


class InvalidState(ToolError):
    code = "INVALID_STATE"


class ExecTimeout(ToolError):
    code = "EXEC_TIMEOUT"


class GDBError(ToolError):
    code = "GDB_ERROR"


class UnsafeDisabled(ToolError):
    code = "UNSAFE_DISABLED"


def ok(**fields: Any) -> dict[str, Any]:
    return {"ok": True, **fields}


def err(exc: BaseException) -> dict[str, Any]:
    if isinstance(exc, ToolError):
        out: dict[str, Any] = {"ok": False, "error": {"code": exc.code, "message": exc.message}}
        if exc.detail is not None:
            out["error"]["detail"] = exc.detail
        return out
    return {"ok": False, "error": {"code": "INTERNAL", "message": f"{type(exc).__name__}: {exc}"}}
