"""Inspection tools (read-only)."""

from __future__ import annotations

from typing import Any, Optional

from ..context import get_backtrace, get_locals, snapshot
from ..errors import GDBError, InvalidState, ok
from ..session import SessionState
from . import guarded


def _require_stopped(sess, *, allow_exited: bool = False) -> None:
    if sess.state == SessionState.RUNNING:
        raise InvalidState("inferior is running; wait for an execution tool to return or call interrupt")
    if sess.state == SessionState.EXITED and not allow_exited:
        raise InvalidState("inferior has exited; restart it with run or close the session")


def register(mcp: Any, manager: Any, config: Any) -> None:

    @mcp.tool()
    @guarded("context")
    async def context(session_id: str, max_frames: int = 10) -> dict[str, Any]:
        """One-shot snapshot: stop reason, current frame, backtrace and locals."""
        sess = manager.get(session_id)
        # last_stop is stale while the inferior runs; an exited inferior is
        # fine — snapshot tolerates the missing stack.
        _require_stopped(sess, allow_exited=True)
        async with sess.lock:
            sess.touch()
            ctx = await snapshot(sess.channel, stop=sess.channel.last_stop or {}, max_frames=max_frames)
            return ok(session_id=sess.id, state=sess.state.value, **ctx)

    @mcp.tool()
    @guarded("backtrace")
    async def backtrace(session_id: str, max_frames: int = 50) -> dict[str, Any]:
        """Stack backtrace of the current thread."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            return ok(session_id=sess.id, backtrace=await get_backtrace(sess.channel, max_frames))

    @mcp.tool()
    @guarded("eval_expression")
    async def eval_expression(session_id: str, expression: str) -> dict[str, Any]:
        """Evaluate an expression in the current frame (no function calls —
        those are the unsafe inferior_call tool)."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            rec = await sess.channel.command(f"-data-evaluate-expression {_quote(expression)}")
            return ok(session_id=sess.id, value=rec.results.get("value"))

    @mcp.tool()
    @guarded("registers")
    async def registers(session_id: str, names: Optional[list[str]] = None) -> dict[str, Any]:
        """Register values (hex). Without `names`, returns all registers."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            name_rec = await sess.channel.command("-data-list-register-names")
            all_names: list[str] = name_rec.results.get("register-names") or []
            if names:
                unknown = [n for n in names if n not in all_names]
                if unknown:
                    raise GDBError(f"unknown register name(s): {', '.join(unknown)}")
                wanted = names
            else:
                wanted = [n for n in all_names if n]
            nums = [i for i, n in enumerate(all_names) if n in wanted]
            val_rec = await sess.channel.command(
                "-data-list-register-values x " + " ".join(str(n) for n in nums)
            )
            out: dict[str, Any] = {}
            for entry in val_rec.results.get("register-values") or []:
                idx = int(entry.get("number", -1))
                value = entry.get("value")
                # Vector registers return large composite strings; keep only
                # plain scalar (hex/decimal) values.
                if not (0 <= idx < len(all_names) and all_names[idx] and isinstance(value, str)):
                    continue
                if value.startswith("0x") or value.lstrip("-").replace(".", "", 1).isdigit():
                    out[all_names[idx]] = value
            return ok(session_id=sess.id, registers=out)

    @mcp.tool()
    @guarded("read_memory")
    async def read_memory(session_id: str, address: str, size: int) -> dict[str, Any]:
        """Read `size` bytes at `address` (hex like "0x7fff..." or an
        expression like "&var"). Returns hex bytes."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            rec = await sess.channel.command(f"-data-read-memory-bytes {address} {size}")
            mem = (rec.results.get("memory") or [{}])[0]
            return ok(
                session_id=sess.id,
                begin=mem.get("begin"),
                size=size,
                hex=mem.get("contents"),
            )

    @mcp.tool()
    @guarded("disassemble")
    async def disassemble(
        session_id: str,
        address: Optional[str] = None,
        count: int = 32,
    ) -> dict[str, Any]:
        """Disassemble `count` instructions starting at `address`
        (defaults to the current program counter)."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            if address is None:
                pc = await sess.channel.command('-data-evaluate-expression "$pc"')
                # Value may carry a symbol annotation: "0x7ff6... <add+14>"
                address = str(pc.results.get("value")).split()[0]
            # End address heuristic: x86-64 insns are <= 15 bytes.
            end = f'"{address} + {count * 15}"'
            rec = await sess.channel.command(f'-data-disassemble -s "{address}" -e {end} -- 0')
            insns = rec.results.get("asm_insns") or []
            compact = [
                {"addr": i.get("address"), "inst": i.get("inst")}
                for i in (insns[:count] if isinstance(insns, list) else [])
                if isinstance(i, dict)
            ]
            return ok(session_id=sess.id, address=address, instructions=compact)

    @mcp.tool()
    @guarded("threads")
    async def threads(session_id: str) -> dict[str, Any]:
        """List threads and the current thread."""
        sess = manager.get(session_id)
        _require_stopped(sess)
        async with sess.lock:
            sess.touch()
            rec = await sess.channel.command("-thread-info")
            ths = [
                {
                    "id": t.get("id"),
                    "target_id": t.get("target-id"),
                    "state": t.get("state"),
                    "func": (t.get("frame") or {}).get("func"),
                    "name": t.get("name"),
                }
                for t in rec.results.get("threads") or []
                if isinstance(t, dict)
            ]
            return ok(
                session_id=sess.id,
                current_thread_id=rec.results.get("current-thread-id"),
                threads=ths,
            )


def _quote(expr: str) -> str:
    return '"' + expr.replace("\\", "\\\\").replace('"', '\\"') + '"'
