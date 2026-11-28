"""idle 投影：任务终态但常驻容器存活时的 DB 运行态。

两条不变量：
- idle 必须能写入已完成的行（绕开终结性守卫），但普通 update 不能把终态
  改写成 idle——那条守卫仍要挡住"正常流程把已完成任务改判"；
- idle 不是终态：进程重启后必须收敛回终态，否则保留策略永远不清理工作区。
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import core.auth as auth
import core.session_store as session_store


class _Fixture(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_patch = patch.object(
            auth, "DB_PATH", Path(self.temp_dir.name) / "sessions.db",
        )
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

    def tearDown(self) -> None:
        self.db_patch.stop()
        self.temp_dir.cleanup()

    def make(self, session_id: str, *, status: str, phase: str, success=None) -> None:
        session_store.create_session(1, "10.0.0.1", session_id=session_id)
        conn = auth.get_db()
        try:
            conn.execute(
                "UPDATE sessions SET status = ?, phase = ?, success = ?, updated_at = ? WHERE id = ?",
                (status, phase, success, "2026-01-01T00:00:00", session_id),
            )
            conn.commit()
        finally:
            conn.close()


class MarkSessionIdleTest(_Fixture):
    def test_idle_bypasses_terminal_guard(self) -> None:
        self.make("s1", status="completed", phase="completed", success=1)
        self.assertTrue(session_store.mark_session_idle("s1"))
        row = session_store.get_session("s1")
        self.assertEqual(row["status"], "idle")
        self.assertEqual(row["phase"], "completed", "阶段与成败必须保持原样")
        self.assertTrue(row["success"])

    def test_normal_update_is_forced_back_to_completed(self) -> None:
        self.make("s1", status="completed", phase="completed", success=1)
        session_store.update_session("s1", status="idle")
        self.assertEqual(
            session_store.get_session("s1")["status"], "completed",
            "终结性守卫仍要挡普通路径的改判",
        )

    def test_missing_row_returns_false(self) -> None:
        self.assertFalse(session_store.mark_session_idle("nope"))


class SettleIdleTest(_Fixture):
    def test_idle_rows_settle_to_terminal_by_phase(self) -> None:
        self.make("done", status="idle", phase="completed", success=1)
        self.make("bad", status="idle", phase="failed", success=0)
        self.make("stop", status="idle", phase="cancelled")
        self.make("mid", status="idle", phase="analysis")

        settled = session_store.mark_idle_sessions_settled()

        self.assertEqual(settled, 4)
        self.assertEqual(session_store.get_session("done")["status"], "completed")
        self.assertEqual(session_store.get_session("bad")["status"], "failed")
        self.assertEqual(session_store.get_session("stop")["status"], "cancelled")
        self.assertEqual(
            session_store.get_session("mid")["status"], "interrupted",
            "非终态阶段归 interrupted，恢复入口才能接上",
        )

    def test_settle_does_not_bump_activity_stamp(self) -> None:
        self.make("done", status="idle", phase="completed", success=1)
        before = session_store.get_session("done")["updated_at"]
        session_store.mark_idle_sessions_settled()
        self.assertEqual(
            session_store.get_session("done")["updated_at"], before,
            "启动收敛不是用户活动，不应刷新 updated_at",
        )

    def test_active_rows_are_untouched(self) -> None:
        self.make("live", status="active", phase="recon")
        session_store.mark_idle_sessions_settled()
        self.assertEqual(session_store.get_session("live")["status"], "active")


if __name__ == "__main__":
    unittest.main()
