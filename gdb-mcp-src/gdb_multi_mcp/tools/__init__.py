"""Tool registration. Each module exposes register(mcp, manager, config)."""

from __future__ import annotations

import functools
import logging
from typing import Any, Callable

from ..errors import GDBError, ToolError, err
from ..logging_config import log_tool_call, tool_timer
from ..mi.channel import MIError

log = logging.getLogger("gdb_multi_mcp.tools")


def guarded(tool_name: str) -> Callable:
    """Convert exceptions to structured errors and log every call."""

    def deco(fn: Callable) -> Callable:
        @functools.wraps(fn)
        async def wrapper(*args: Any, **kwargs: Any) -> dict[str, Any]:
            timer = tool_timer()
            session_id = kwargs.get("session_id")
            try:
                result = await fn(*args, **kwargs)
            except MIError as e:
                log_tool_call(tool_name, session_id=session_id, duration_ms=timer.duration_ms,
                              ok=False, error_code=GDBError.code)
                return err(GDBError(str(e), detail=e.results or None))
            except ToolError as e:
                log_tool_call(tool_name, session_id=session_id, duration_ms=timer.duration_ms,
                              ok=False, error_code=e.code)
                return err(e)
            except Exception as e:  # noqa: BLE001 - tools must never raise to the client
                log.exception("tool %s failed", tool_name)
                log_tool_call(tool_name, session_id=session_id, duration_ms=timer.duration_ms,
                              ok=False, error_code="INTERNAL")
                return err(e)
            _err_val = result.get("error") if isinstance(result, dict) else None
            _err_code = _err_val.get("code") if isinstance(_err_val, dict) else None
            log_tool_call(tool_name, session_id=session_id, duration_ms=timer.duration_ms,
                          ok=bool(result.get("ok", True)) if isinstance(result, dict) else False,
                          error_code=_err_code)
            if not isinstance(result, dict):
                return {"ok": True, "result": str(result)}
            return result

        return wrapper

    return deco


def register_all(mcp: Any, manager: Any, config: Any) -> None:
    from . import breakpoints, dashboard, execution, heap, inspection, lifecycle, memory, meta, navigation, reverse, rr, symbols, unsafe_tools, watchpoints

    lifecycle.register(mcp, manager, config)
    breakpoints.register(mcp, manager, config)
    execution.register(mcp, manager, config)
    inspection.register(mcp, manager, config)
    reverse.register(mcp, manager, config)
    rr.register(mcp, manager, config)
    meta.register(mcp, manager, config)
    # Interactive / pwndbg-style tools.
    navigation.register(mcp, manager, config)
    watchpoints.register(mcp, manager, config)
    memory.register(mcp, manager, config)
    symbols.register(mcp, manager, config)
    dashboard.register(mcp, manager, config)
    heap.register(mcp, manager, config)
    if config.unsafe:
        unsafe_tools.register(mcp, manager, config)
