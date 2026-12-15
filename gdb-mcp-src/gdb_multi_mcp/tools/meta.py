"""Self-description and health tools."""

from __future__ import annotations

import shutil
import time
from typing import Any

from .. import __version__
from ..errors import ok
from . import guarded

_BASE_TOOLS = [
    "create_session", "attach", "load_core", "connect_target", "close_session", "list_sessions",
    "set_breakpoint", "delete_breakpoint",
    "run", "continue", "step", "next", "finish", "interrupt",
    "reverse_continue", "reverse_step", "reverse_next", "reverse_finish",
    "context", "backtrace", "eval_expression", "registers", "read_memory", "disassemble", "threads",
    "rr_record", "start_replay_session",
    "capabilities", "server_health", "session_diagnostics",
    # Interactive / pwndbg-style tools.
    "select_frame", "select_thread", "up_frame", "down_frame",
    "set_watchpoint", "delete_watchpoint", "set_catchpoint", "list_breakpoints",
    "vmmap", "telescope", "hexdump", "search_memory", "find_pattern",
    "symbol_lookup", "info_sections", "info_functions", "plt_entries", "got_entries",
    "dashboard", "stack_view", "source_context", "near_pc",
    # Heap analysis (PWN).
    "heap_chunk", "heap_layout", "heap_bins", "heap_arena",
]
_UNSAFE_TOOLS = ["exec_raw_command", "batch_commands", "write_memory", "inferior_call"]

_started_at = time.monotonic()


def register(mcp: Any, manager: Any, config: Any) -> None:

    @mcp.tool()
    @guarded("capabilities")
    async def capabilities() -> dict[str, Any]:
        """Describe this server: version, safety mode, registered tools, and
        which debug backends (gdb / rr / gdbserver) are available."""
        return ok(
            server="gdb-multi-mcp",
            version=__version__,
            unsafe_mode=config.unsafe,
            tools=_BASE_TOOLS + (_UNSAFE_TOOLS if config.unsafe else []),
            unsafe_tools_available=_UNSAFE_TOOLS,
            backends={
                "gdb_default_path": config.gdb_path,
                "rr": shutil.which("rr") is not None,
                "gdbserver": shutil.which("gdbserver") is not None,
            },
            transports=["stdio", "http"],
            defaults={
                "idle_timeout": config.idle_timeout,
                "exec_timeout": config.exec_timeout,
            },
        )

    @mcp.tool()
    @guarded("server_health")
    async def server_health() -> dict[str, Any]:
        """Liveness and resource usage: uptime, session count, per-session gdb
        process liveness, reaper status."""
        sessions = manager.list()
        dead = [s["session_id"] for s in sessions if not s["gdb_alive"]]
        return ok(
            status="ok" if not dead else "degraded",
            uptime_seconds=round(time.monotonic() - _started_at, 1),
            session_count=len(sessions),
            sessions_with_dead_gdb=dead,
            reaper={
                "idle_timeout": manager.idle_timeout,
                "interval": manager.reaper_interval,
                "reaped_count": manager.reaped_count,
            },
            unsafe_mode=config.unsafe,
        )

    @mcp.tool()
    @guarded("session_diagnostics")
    async def session_diagnostics(session_id: str) -> dict[str, Any]:
        """Per-session internals: state, MI feature list, last stop, pending
        tokens, command counters and the tail of the gdb console output."""
        sess = manager.get(session_id)
        ch = sess.channel
        return ok(
            **sess.info(),
            mi_features=ch.features,
            pending_tokens=len(ch._pending),  # noqa: SLF001
            command_count=ch.command_count,
            exec_stats=sess.exec_stats,
            last_stop=ch.last_stop,
            record_fallback=sess.record_fallback,
            attached_pid=sess.attached_pid,
            console_tail=list(ch.console_buffer)[-20:],
        )
