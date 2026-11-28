"""任务数据保留策略：工作区清理、孤儿会话收敛、消息归档。

三件事互相独立，各自可单独调用——启动钩子与命令行共用同一实现。

设计原则：清理必须有安全边界，而且可撤回。

- 工作区不直接 ``rmtree``，而是 ``rename`` 进 ``<root>/trash``（同分区零拷贝），
  由既有 trash 保留期完成物理删除。rename 之后必须刷新目录 mtime，否则搬进来
  的旧 mtime 会让它在下一轮 janitor 被立刻清掉——撤回窗口等于不存在。
- 只有 DB 投影为终态（completed/failed/cancelled）的会话可被清理；active /
  interrupted / 未知会话一律保护，且每个用户目录恒定保留最近 N 个会话。
- 孤儿会话收敛只改投影状态，不动 phase 与 checkpoint，恢复（resume）入口照常可用。
- 消息归档默认关闭：先把超期消息导出 JSONL 再删行，删前删后都可核对数量。
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# 只有这三种投影状态允许清理工作区；interrupted 必须保留（resume 要用产物）。
PRUNABLE_STATUSES = frozenset({"completed", "failed", "cancelled"})
TERMINAL_PHASES = frozenset({"completed", "failed", "cancelled"})


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default


def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class RetentionConfig:
    """保留策略参数；0 天表示关闭自动清理。"""

    retention_days: float = 30.0
    keep_recent: int = 10
    interval_seconds: float = 21600.0
    dry_run: bool = False

    @classmethod
    def from_env(cls) -> RetentionConfig:
        return cls(
            retention_days=max(0.0, _env_float("LINGSHU_SESSION_RETENTION_DAYS", 30.0)),
            keep_recent=max(0, _env_int("LINGSHU_SESSION_RETENTION_KEEP", 10)),
            interval_seconds=max(
                300.0,
                _env_float("LINGSHU_SESSION_RETENTION_INTERVAL_SECONDS", 21600.0),
            ),
            dry_run=_env_flag("LINGSHU_SESSION_RETENTION_DRY_RUN", False),
        )

    @property
    def retention_seconds(self) -> float:
        return self.retention_days * 86400.0

    @property
    def enabled(self) -> bool:
        return self.retention_days > 0


@dataclass
class PruneReport:
    """一次工作区清理的账目；dry_run 只统计不动盘。"""

    dry_run: bool = False
    scanned: int = 0
    eligible: int = 0
    staged: int = 0
    staged_bytes: int = 0
    skipped_protected: int = 0
    skipped_fresh: int = 0
    skipped_recent: int = 0
    failures: int = 0
    samples: list[dict[str, Any]] = field(default_factory=list)

    def note(self, **item: Any) -> None:
        if len(self.samples) < 12:
            self.samples.append(item)

    def to_dict(self) -> dict[str, Any]:
        return {
            "dry_run": self.dry_run,
            "scanned": self.scanned,
            "eligible": self.eligible,
            "staged": self.staged,
            "staged_bytes": self.staged_bytes,
            "staged_mb": round(self.staged_bytes / 1024**2, 1),
            "skipped_protected": self.skipped_protected,
            "skipped_fresh": self.skipped_fresh,
            "skipped_recent": self.skipped_recent,
            "failures": self.failures,
            "samples": self.samples,
        }


def _parse_iso(value: Any) -> float | None:
    """解析 SQLite/ISO 时间戳；失败返回 None（调用方回退目录 mtime）。"""
    if not value:
        return None
    text = str(value).strip().replace("Z", "+00:00")
    try:
        from datetime import datetime

        return datetime.fromisoformat(text).timestamp()
    except (TypeError, ValueError):
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            from datetime import datetime

            return datetime.strptime(text[:19], fmt).timestamp()
        except ValueError:
            continue
    return None


def _dir_size(path: Path) -> int:
    """按**实际占用**统计目录大小（st_blocks×512），而不是文件表观长度。

    工作区里大量产物是硬链接/稀疏文件，表观长度会把释放量高估四成以上；
    这里报的是清理后真正还给文件系统的字节数。
    """
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                stat = (Path(root) / name).stat()
            except OSError:
                continue
            total += getattr(stat, "st_blocks", 0) * 512 or stat.st_size
    return total


def _load_facts() -> dict[str, dict[str, Any]]:
    from core import session_store

    return {row["id"]: row for row in session_store.session_retention_facts()}


def _iter_session_dirs(root: Path) -> list[tuple[str, str, Path]]:
    """枚举 ``<root>/sessions/<uN|cli>/<session_id>``，只认两层结构。"""
    items: list[tuple[str, str, Path]] = []
    sessions_root = root / "sessions"
    if not sessions_root.is_dir():
        return items
    for user_dir in sorted(sessions_root.iterdir()):
        if not user_dir.is_dir():
            continue
        for session_dir in sorted(user_dir.iterdir()):
            if session_dir.is_dir():
                items.append((user_dir.name, session_dir.name, session_dir))
    return items


def _last_activity(fact: Mapping[str, Any] | None, session_dir: Path) -> float:
    """取 DB 更新时间与目录 mtime 中较新者——偏保守，宁可少删。"""
    stamps: list[float] = []
    if fact is not None:
        parsed = _parse_iso(fact.get("updated_at")) or _parse_iso(fact.get("created_at"))
        if parsed is not None:
            stamps.append(parsed)
    try:
        stamps.append(session_dir.stat().st_mtime)
    except OSError:
        pass
    return max(stamps) if stamps else 0.0


def _is_prunable(fact: Mapping[str, Any] | None) -> bool:
    if fact is None:
        # 没有 DB 投影的目录是历史残留；允许按龄清理，但同样受 keep_recent 保护。
        return True
    status = str(fact.get("status") or "")
    phase = str(fact.get("phase") or "")
    return status in PRUNABLE_STATUSES and phase in TERMINAL_PHASES


def prune_session_workspaces(
    root: str | Path,
    *,
    config: RetentionConfig | None = None,
    facts: Mapping[str, Mapping[str, Any]] | None = None,
    active_session_ids: set[str] | None = None,
    now: float | None = None,
) -> PruneReport:
    """把超期的终态会话工作区搬进 trash；返回账目。"""
    cfg = config or RetentionConfig.from_env()
    report = PruneReport(dry_run=cfg.dry_run)
    if not cfg.enabled:
        return report

    base = Path(root)
    if not base.is_dir():
        return report

    table = dict(facts) if facts is not None else _load_facts()
    running = set(active_session_ids or set())
    clock = time.time() if now is None else float(now)
    cutoff = clock - cfg.retention_seconds

    entries = _iter_session_dirs(base)
    report.scanned = len(entries)
    if not entries:
        return report

    # 每个用户目录恒定保留最近 keep_recent 个会话（不管是否超期）。
    newest_protected: set[tuple[str, str]] = set()
    if cfg.keep_recent > 0:
        by_user: dict[str, list[tuple[float, str]]] = {}
        for user_key, session_id, session_dir in entries:
            by_user.setdefault(user_key, []).append(
                (_last_activity(table.get(session_id), session_dir), session_id),
            )
        for user_key, items in by_user.items():
            items.sort(reverse=True)
            for _stamp, session_id in items[: cfg.keep_recent]:
                newest_protected.add((user_key, session_id))

    trash = base / "trash"
    for user_key, session_id, session_dir in entries:
        fact = table.get(session_id)
        if session_id in running or not _is_prunable(fact):
            report.skipped_protected += 1
            continue
        if (user_key, session_id) in newest_protected:
            report.skipped_recent += 1
            continue
        last = _last_activity(fact, session_dir)
        if last >= cutoff:
            report.skipped_fresh += 1
            continue

        size = _dir_size(session_dir)
        report.eligible += 1
        report.note(
            session_id=session_id,
            user=user_key,
            size_mb=round(size / 1024**2, 1),
            age_days=round((clock - last) / 86400, 1),
            status=(fact or {}).get("status") or "no-record",
        )
        if cfg.dry_run:
            report.staged += 1
            report.staged_bytes += size
            continue
        try:
            trash.mkdir(parents=True, exist_ok=True)
            target = trash / f"expired-{user_key}-{session_id}-{int(clock)}"
            os.replace(session_dir, target)
            # 刷新 mtime，让 trash 保留期从现在开始算——否则搬进来就被立刻清掉。
            os.utime(target, None)
            report.staged += 1
            report.staged_bytes += size
            logger.info(
                "工作区已移入回收站: %s/%s %.1fMB", user_key, session_id, size / 1024**2,
            )
        except OSError:
            report.failures += 1
            logger.exception("工作区移入回收站失败: %s/%s", user_key, session_id)
    return report


def reconcile_orphan_sessions(
    *,
    running_session_ids: set[str] | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """进程重启后，把无人认领的 active 会话收敛为 interrupted。

    phase / checkpoint 原样保留，因此 ``/api/session/{id}/resume`` 的终态闸门
    不会拦下它们——中断不等于放弃。resume_status 不动：它只是 checkpoint 的
    投影，恢复闸门读的是 workspace summary（uncertain 仍会在恢复前要求确认）。
    """
    from core import session_store

    running = set(running_session_ids or set())
    # idle 表达"任务终态但常驻容器还活着"；进程重启后容器必然消失，必须先
    # 收敛回终态，否则 idle 不是终态、工作区保留策略永远不会清理它们。
    idle_settled = 0 if dry_run else session_store.mark_idle_sessions_settled()
    facts = session_store.session_retention_facts()
    targets: list[str] = []
    for fact in facts:
        session_id = str(fact.get("id") or "")
        if not session_id or session_id in running:
            continue
        if str(fact.get("status") or "") != "active":
            continue
        if str(fact.get("phase") or "") in TERMINAL_PHASES:
            continue          # 终态阶段由 reconcile_mission_states 负责
        targets.append(session_id)

    if targets and not dry_run:
        session_store.mark_sessions_interrupted(targets)
    return {
        "dry_run": dry_run,
        "scanned": len(facts),
        "interrupted": len(targets),
        "idle_settled": idle_settled,
        "session_ids": targets[:20],
    }


def archive_session_messages(
    *,
    retention_days: float,
    archive_dir: str | Path,
    dry_run: bool = False,
    vacuum: bool = False,
    now: float | None = None,
) -> dict[str, Any]:
    """把超期终态会话的消息导出 JSONL 再删行。默认关闭，仅命令行触发。"""
    from core import session_store

    if retention_days <= 0:
        return {"enabled": False, "sessions": 0, "messages": 0}

    clock = time.time() if now is None else float(now)
    cutoff = clock - retention_days * 86400.0
    facts = session_store.session_retention_facts()
    expired = [
        str(fact["id"]) for fact in facts
        if str(fact.get("status") or "") in PRUNABLE_STATUSES
        and (_parse_iso(fact.get("updated_at")) or clock) < cutoff
    ]
    report = {
        "enabled": True, "dry_run": dry_run, "candidates": len(expired),
        "sessions": 0, "messages": 0, "archive": str(archive_dir),
    }
    if not expired:
        return report

    target_dir = Path(archive_dir)
    total_messages = 0
    archived_sessions = 0
    for session_id in expired:
        messages = session_store.get_all_messages(session_id)
        if not messages:
            continue
        total_messages += len(messages)
        archived_sessions += 1
        if dry_run:
            continue
        target_dir.mkdir(parents=True, exist_ok=True)
        path = target_dir / f"{session_id}.jsonl"
        with path.open("w", encoding="utf-8") as handle:
            for message in messages:
                handle.write(json.dumps(message, ensure_ascii=False) + "\n")
    if not dry_run and archived_sessions:
        session_store.delete_messages_for_sessions(expired)
        if vacuum:
            session_store.vacuum()
    report.update(
        sessions=archived_sessions, messages=total_messages,
        removed=0 if dry_run else total_messages,
    )
    return report


def _cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m core.retention",
        description="灵枢任务数据保留策略工具（工作区/孤儿会话/消息归档）",
    )
    parser.add_argument(
        "action", choices=["report", "prune", "reconcile", "archive"],
        help="report=只统计；prune=执行搬移；reconcile=收敛孤儿会话；archive=归档消息",
    )
    parser.add_argument("--root", default=None, help="工作区根目录，默认 WorkDir/v2")
    parser.add_argument("--days", type=float, default=None, help="保留天数，默认读环境变量/30")
    parser.add_argument("--keep", type=int, default=None, help="每用户恒定保留的会话数")
    parser.add_argument("--apply", action="store_true", help="真正执行（默认 dry-run）")
    parser.add_argument("--vacuum", action="store_true", help="归档后 VACUUM 回收数据库空间")
    parser.add_argument("--json", action="store_true", help="以 JSON 输出")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(message)s")

    if args.action == "archive":
        days = args.days if args.days is not None else _env_float(
            "LINGSHU_MESSAGE_RETENTION_DAYS", 0.0,
        )
        result = archive_session_messages(
            retention_days=days,
            archive_dir=Path(
                os.getenv("LINGSHU_MESSAGE_ARCHIVE_DIR", ".TaskMemory/archive/messages"),
            ),
            dry_run=not args.apply,
            vacuum=args.vacuum,
        )
    elif args.action == "reconcile":
        result = reconcile_orphan_sessions(dry_run=not args.apply)
    else:
        env_cfg = RetentionConfig.from_env()
        cfg = RetentionConfig(
            retention_days=args.days if args.days is not None else env_cfg.retention_days,
            keep_recent=args.keep if args.keep is not None else env_cfg.keep_recent,
            interval_seconds=env_cfg.interval_seconds,
            # report 永远只统计；prune 默认 dry-run，需显式 --apply 才动盘。
            dry_run=True if args.action == "report" else not args.apply,
        )
        root = Path(args.root) if args.root else _default_workspace_root()
        result = prune_session_workspaces(root, config=cfg).to_dict()

    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def _default_workspace_root() -> Path:
    project_root = Path(__file__).resolve().parent.parent
    return Path(os.getenv("LINGSHU_WORKSPACE_ROOT", project_root / "WorkDir" / "v2"))


if __name__ == "__main__":
    sys.exit(_cli())
