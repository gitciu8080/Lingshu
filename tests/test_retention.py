"""任务数据保留策略测试（core/retention.py）。

覆盖三条安全边界，它们中任意一条失守都会造成不可逆的数据损失：
- 终态会话超期才可清理；active/interrupted 与每用户最近 N 个恒受保护；
- 清理是「搬进 trash」而非直接删除，且搬移后 mtime 刷新（撤回窗口真实存在）；
- 孤儿会话收敛只改投影状态，phase 不动，resume 才不会失效。
"""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import core.auth as auth
import core.session_store as session_store
from core import retention
from core.retention import RetentionConfig

OLD_STAMP = "2026-01-01T00:00:00"
OLD_DAYS = 300


class _RetentionFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        base = Path(self.temp_dir.name)
        self.db_patch = patch.object(auth, "DB_PATH", base / "sessions.db")
        self.db_patch.start()
        conn = auth.get_db()
        try:
            conn.execute(
                "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL)"
            )
            conn.execute("INSERT INTO users (id, username) VALUES (1, 'tester')")
            conn.commit()
        finally:
            conn.close()
        session_store.init_sessions_db()
        self.root = base / "v2"

    def tearDown(self) -> None:
        self.db_patch.stop()
        self.temp_dir.cleanup()

    # ── 构造工具 ──

    def make_session(
        self,
        session_id: str,
        *,
        status: str = "completed",
        phase: str = "completed",
        resume_status: str = "fresh",
        updated_at: str | None = OLD_STAMP,
    ) -> None:
        session_store.create_session(1, "10.0.0.1", session_id=session_id)
        conn = auth.get_db()
        try:
            conn.execute(
                "UPDATE sessions SET status = ?, phase = ?, resume_status = ? WHERE id = ?",
                (status, phase, resume_status, session_id),
            )
            if updated_at is not None:
                conn.execute(
                    "UPDATE sessions SET updated_at = ? WHERE id = ?",
                    (updated_at, session_id),
                )
            conn.commit()
        finally:
            conn.close()

    def make_workspace(
        self,
        session_id: str,
        *,
        user_dir: str = "u1",
        age_days: float = OLD_DAYS,
        size: int = 2048,
    ) -> Path:
        directory = self.root / "sessions" / user_dir / session_id
        artifacts = directory / "artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        (artifacts / "tool.log").write_text("x" * size, encoding="utf-8")
        stamp = time.time() - age_days * 86400
        os.utime(directory, (stamp, stamp))
        return directory

    def config(self, **overrides) -> RetentionConfig:
        params = {"retention_days": 30, "keep_recent": 0, "dry_run": False}
        params.update(overrides)
        return RetentionConfig(**params)


class PruneSessionWorkspacesTest(_RetentionFixture):
    def test_expired_terminal_workspace_moves_to_trash(self) -> None:
        self.make_session("s-done")
        directory = self.make_workspace("s-done")
        report = retention.prune_session_workspaces(self.root, config=self.config())

        self.assertEqual(report.staged, 1)
        self.assertFalse(directory.exists(), "超期终态工作区应已移走")
        moved = list((self.root / "trash").iterdir())
        self.assertEqual(len(moved), 1)
        self.assertIn("s-done", moved[0].name)

    def test_staged_workspace_mtime_is_refreshed(self) -> None:
        self.make_session("s-fresh-stamp")
        self.make_workspace("s-fresh-stamp")
        retention.prune_session_workspaces(self.root, config=self.config())

        moved = next((self.root / "trash").iterdir())
        age = time.time() - moved.stat().st_mtime
        self.assertLess(age, 60, "搬入 trash 后必须刷新 mtime，否则保留期为 0")

    def test_active_and_interrupted_sessions_are_protected(self) -> None:
        self.make_session("s-live", status="active", phase="recon")
        self.make_session(
            "s-paused", status="interrupted", phase="exploitation", resume_status="resumable",
        )
        self.make_workspace("s-live")
        self.make_workspace("s-paused")

        report = retention.prune_session_workspaces(self.root, config=self.config())

        self.assertEqual(report.staged, 0)
        self.assertEqual(report.skipped_protected, 2)
        self.assertTrue((self.root / "sessions" / "u1" / "s-live").exists())
        self.assertTrue((self.root / "sessions" / "u1" / "s-paused").exists())

    def test_recent_terminal_session_is_kept(self) -> None:
        self.make_session("s-new")
        self.make_workspace("s-new", age_days=1)

        report = retention.prune_session_workspaces(self.root, config=self.config())

        self.assertEqual(report.staged, 0)
        self.assertEqual(report.skipped_fresh, 1)

    def test_keep_recent_per_user_wins_over_age(self) -> None:
        for sid, age in (("s-100", 100), ("s-200", 200), ("s-300", 300)):
            self.make_session(sid)
            self.make_workspace(sid, age_days=age)

        report = retention.prune_session_workspaces(
            self.root, config=self.config(keep_recent=2),
        )

        self.assertEqual(report.staged, 1)
        self.assertEqual(report.skipped_recent, 2)
        self.assertFalse((self.root / "sessions" / "u1" / "s-300").exists())
        self.assertTrue((self.root / "sessions" / "u1" / "s-200").exists())
        self.assertTrue((self.root / "sessions" / "u1" / "s-100").exists())

    def test_dry_run_stages_nothing(self) -> None:
        self.make_session("s-dry")
        directory = self.make_workspace("s-dry")

        report = retention.prune_session_workspaces(
            self.root, config=self.config(dry_run=True),
        )

        self.assertTrue(report.dry_run)
        self.assertEqual(report.eligible, 1)
        self.assertEqual(report.staged, 1)
        self.assertTrue(directory.exists(), "dry-run 不得动盘")
        self.assertFalse((self.root / "trash").exists())

    def test_running_session_ids_are_never_pruned(self) -> None:
        self.make_session("s-running", status="completed", phase="completed")
        self.make_workspace("s-running")

        report = retention.prune_session_workspaces(
            self.root, config=self.config(), active_session_ids={"s-running"},
        )

        self.assertEqual(report.staged, 0)
        self.assertEqual(report.skipped_protected, 1)

    def test_dir_without_db_record_is_prunable_by_age(self) -> None:
        self.make_workspace("s-ghost")

        report = retention.prune_session_workspaces(self.root, config=self.config())

        self.assertEqual(report.staged, 1)

    def test_disabled_policy_does_nothing(self) -> None:
        self.make_session("s-off")
        directory = self.make_workspace("s-off")

        report = retention.prune_session_workspaces(
            self.root, config=self.config(retention_days=0),
        )

        self.assertEqual(report.scanned, 0)
        self.assertTrue(directory.exists())


class ReconcileOrphanSessionsTest(_RetentionFixture):
    def test_active_sessions_become_interrupted_and_keep_resume_state(self) -> None:
        self.make_session("s-goal", status="active", phase="recon", resume_status="fresh")
        self.make_session("s-run", status="active", phase="analysis", resume_status="running")
        self.make_session("s-unsure", status="active", phase="exploitation",
                          resume_status="uncertain")
        self.make_session("s-done", status="completed", phase="completed")

        result = retention.reconcile_orphan_sessions()

        self.assertEqual(result["interrupted"], 3)
        facts = {row["id"]: row for row in session_store.session_retention_facts()}
        self.assertEqual(facts["s-goal"]["status"], "interrupted")
        self.assertEqual(facts["s-goal"]["phase"], "recon", "phase 必须原样保留供 resume 使用")
        # resume_status 是 checkpoint.json 的投影，收敛不得改写它——改写会被
        # 启动投影按 JSON 原值改回来，每次重启白跑一轮。
        self.assertEqual(facts["s-goal"]["resume_status"], "fresh")
        self.assertEqual(facts["s-run"]["resume_status"], "running")
        self.assertEqual(facts["s-unsure"]["resume_status"], "uncertain")
        self.assertEqual(facts["s-done"]["status"], "completed")

    def test_running_session_is_excluded(self) -> None:
        self.make_session("s-live", status="active", phase="recon")

        result = retention.reconcile_orphan_sessions(running_session_ids={"s-live"})

        self.assertEqual(result["interrupted"], 0)
        facts = {row["id"]: row for row in session_store.session_retention_facts()}
        self.assertEqual(facts["s-live"]["status"], "active")

    def test_dry_run_reports_without_writing(self) -> None:
        self.make_session("s-dry", status="active", phase="recon")

        result = retention.reconcile_orphan_sessions(dry_run=True)

        self.assertEqual(result["interrupted"], 1)
        facts = {row["id"]: row for row in session_store.session_retention_facts()}
        self.assertEqual(facts["s-dry"]["status"], "active")

    def test_interrupted_status_survives_mission_projection(self) -> None:
        """启动投影不能把 interrupted 复活成 active（否则每次重启都改判一轮）。"""
        import core.persistence_service as ps

        sessions_dir = Path(self.temp_dir.name) / "sessions"
        sessions_dir.mkdir(exist_ok=True)
        self.make_session("s-proj", status="interrupted", phase="recon",
                          resume_status="resumable")
        (sessions_dir / "s-proj.json").write_text(
            json.dumps({"phase": "recon", "title": "投影测试"}), encoding="utf-8",
        )

        asyncio.run(ps.reconcile_mission_states(sessions_dir))

        facts = {row["id"]: row for row in session_store.session_retention_facts()}
        self.assertEqual(facts["s-proj"]["status"], "interrupted")
        self.assertEqual(facts["s-proj"]["phase"], "recon")

    def test_terminal_session_is_not_resurrected_from_stale_mission_json(self) -> None:
        """异常收尾只写 DB 不写 JSON phase：投影不得按旧 phase 把 failed 复活。"""
        import core.persistence_service as ps

        sessions_dir = Path(self.temp_dir.name) / "sessions"
        sessions_dir.mkdir(exist_ok=True)
        self.make_session("s-broken", status="failed", phase="failed")
        (sessions_dir / "s-broken.json").write_text(
            json.dumps({"phase": "analysis", "title": "异常收尾"}), encoding="utf-8",
        )

        repaired = asyncio.run(ps.reconcile_mission_states(sessions_dir))

        self.assertEqual(repaired, 0, "终态会话不应产生改判操作")
        facts = {row["id"]: row for row in session_store.session_retention_facts()}
        self.assertEqual(facts["s-broken"]["status"], "failed")
        self.assertEqual(facts["s-broken"]["phase"], "failed")


class IdleRetentionTest(_RetentionFixture):
    """idle（容器还热着）不是终态：工作区必须受保护，重启收敛后才可清理。"""

    def test_idle_workspace_is_protected(self) -> None:
        self.make_session("s-idle", status="idle", phase="completed")
        self.make_workspace("s-idle")

        report = retention.prune_session_workspaces(self.root, config=self.config())

        self.assertEqual(report.staged, 0)
        self.assertEqual(report.skipped_protected, 1)
        self.assertTrue((self.root / "sessions" / "u1" / "s-idle").exists())

    def test_startup_settle_releases_idle_for_pruning(self) -> None:
        self.make_session("s-idle", status="idle", phase="completed")
        self.make_workspace("s-idle")

        result = retention.reconcile_orphan_sessions()

        self.assertGreaterEqual(result["idle_settled"], 1)
        self.assertEqual(
            session_store.get_session("s-idle")["status"], "completed",
            "进程重启后容器不存在，idle 必须收敛回终态",
        )
        report = retention.prune_session_workspaces(self.root, config=self.config())
        self.assertEqual(report.staged, 1, "收敛后应重新纳入保留策略")


class ArchiveSessionMessagesTest(_RetentionFixture):
    def _seed(self) -> None:
        self.make_session("s-old", status="completed", phase="completed")
        for index in range(3):
            session_store.add_message("s-old", "agent", f"消息 {index}")

    def test_disabled_by_default(self) -> None:
        self._seed()
        result = retention.archive_session_messages(
            retention_days=0, archive_dir=Path(self.temp_dir.name) / "archive",
        )
        self.assertFalse(result["enabled"])
        self.assertEqual(len(session_store.get_all_messages("s-old")), 3)

    def test_dry_run_counts_without_deleting(self) -> None:
        self._seed()
        archive = Path(self.temp_dir.name) / "archive"

        result = retention.archive_session_messages(
            retention_days=7, archive_dir=archive, dry_run=True,
        )

        self.assertEqual(result["candidates"], 1)
        self.assertEqual(result["messages"], 3)
        self.assertFalse(archive.exists())
        self.assertEqual(len(session_store.get_all_messages("s-old")), 3)

    def test_apply_archives_then_deletes(self) -> None:
        self._seed()
        archive = Path(self.temp_dir.name) / "archive"

        result = retention.archive_session_messages(
            retention_days=7, archive_dir=archive, dry_run=False,
        )

        self.assertEqual(result["removed"], 3)
        exported = archive / "s-old.jsonl"
        self.assertTrue(exported.is_file())
        lines = exported.read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(len(lines), 3)
        self.assertEqual(json.loads(lines[0])["content"], "消息 0")
        self.assertEqual(session_store.get_all_messages("s-old"), [])


if __name__ == "__main__":
    unittest.main()
