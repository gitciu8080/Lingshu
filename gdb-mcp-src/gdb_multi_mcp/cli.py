"""Command-line entry point."""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .config import Config
from .logging_config import setup_logging


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="gdb-multi-mcp",
        description="Multi-session, multi-architecture GDB debugging over MCP (GDB/MI only).",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--transport", choices=["stdio", "http"], default=None,
                   help="MCP transport (default: stdio; 'http' is Streamable HTTP, no SSE)")
    p.add_argument("--host", default=None, help="HTTP bind host (default: 127.0.0.1)")
    p.add_argument("--port", type=int, default=None, help="HTTP port (default: 8000)")
    p.add_argument("--unsafe", action="store_true",
                   help="Register escape-hatch tools (exec_raw_command, batch_commands, "
                        "write_memory, inferior_call). Also: GDB_MCP_UNSAFE=1")
    p.add_argument("--idle-timeout", type=int, default=None,
                   help="Seconds before an idle session is reaped (default: 300)")
    p.add_argument("--exec-timeout", type=int, default=None,
                   help="Default seconds an execution tool waits for the inferior to stop (default: 60)")
    p.add_argument("--gdb-path", default=None,
                   help="Default gdb executable (e.g. gdb-multiarch, arm-none-eabi-gdb)")
    p.add_argument("--log-level", default=None, help="DEBUG/INFO/WARNING/ERROR (default: INFO)")
    p.add_argument("--log-file", default=None, help="Log file (default: stderr)")
    return p


def parse_config(argv: list[str] | None = None) -> Config:
    args = build_parser().parse_args(argv)
    cfg = Config.from_env()
    if args.transport:
        cfg.transport = args.transport
    if args.host:
        cfg.host = args.host
    if args.port is not None:
        cfg.port = args.port
    cfg.unsafe = cfg.unsafe or args.unsafe
    if args.idle_timeout is not None:
        cfg.idle_timeout = args.idle_timeout
    if args.exec_timeout is not None:
        cfg.exec_timeout = args.exec_timeout
    if args.gdb_path:
        cfg.gdb_path = args.gdb_path
    if args.log_level:
        cfg.log_level = args.log_level
    if args.log_file:
        cfg.log_file = args.log_file
    return cfg


def main() -> None:
    cfg = parse_config()
    setup_logging(cfg.log_level, cfg.log_file)
    from .server import run_server

    try:
        run_server(cfg)
    except KeyboardInterrupt:
        sys.exit(0)


if __name__ == "__main__":
    main()
