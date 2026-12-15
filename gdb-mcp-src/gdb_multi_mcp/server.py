"""FastMCP server assembly."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any

from fastmcp import FastMCP

from . import __version__
from .config import Config
from .manager import SessionManager
from .tools import register_all


def build_server(config: Config) -> FastMCP:
    manager = SessionManager(idle_timeout=config.idle_timeout)

    @asynccontextmanager
    async def lifespan(server: FastMCP):
        manager.start()
        try:
            yield {"manager": manager}
        finally:
            await manager.shutdown()

    mcp = FastMCP(
        name="gdb-multi-mcp",
        version=__version__,
        instructions=(
            "Multi-session GDB debugging via GDB/MI with pwndbg-style interactive "
            "debugging. Workflow: create_session (or attach / load_core / "
            "connect_target) -> set_breakpoint / set_watchpoint -> run -> "
            "inspect with dashboard / context / backtrace / eval_expression -> "
            "navigate with select_frame / select_thread / up_frame / down_frame -> "
            "analyse memory with vmmap / telescope / hexdump / search_memory -> "
            "heap analysis with heap_chunk / heap_layout / heap_bins / heap_arena -> "
            "continue/step/next/finish -> close_session. "
            "Execution tools block until the inferior stops; on timeout, call "
            "interrupt. For rich context on every stop, use dashboard. "
            "Remote and rr-replay sessions cannot run — use continue. "
            "Call capabilities() for the full tool list and safety mode."
        ),
        lifespan=lifespan,
    )
    register_all(mcp, manager, config)
    mcp._gdb_multi = {"manager": manager, "config": config}  # noqa: SLF001 - test hook
    return mcp


def run_server(config: Config) -> None:
    mcp = build_server(config)
    if config.transport == "http":
        mcp.run(transport="http", host=config.host, port=config.port)
    else:
        mcp.run(transport="stdio")
