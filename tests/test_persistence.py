"""持久化与审计链（合并自 5 个历史测试文件）。

本文件由分批测试整合生成：各组用例保持原样，仅合并 import 与顶层命名，
重名符号以 `<来源模块>__<原名>` 前缀区分。
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from core import retention
from core.TaskState import (
    MissionState,
    MissionStore,
    AuditEvent,
    verify_audit_chain,
)
from core.TaskState import (
    MissionState,
    MissionStore,
    MissionStoreCorruptedError,
    Phase,
)
from core.retention import RetentionConfig
from pathlib import Path
from unittest.mock import patch
import asyncio
import core.auth as auth
import core.session_store as session_store
import json
import os
import tempfile
import time
import unittest


# ── 来源: test_session_store_v3.py — session_store v0.3.0 测试：blob 引用表、删除孤儿判定、Workspace 字段。 ──
#    
#    覆盖计划验收项：
#    - 删除测试：删除会话只清理所属引用；共享 blob 在最后一个引用删除前保留。

class SessionStoreV3Test(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_patch = patch.object(
            auth,
            "DB_PATH",
            Path(self.temp_dir.name) / "sessions.db",
        )
        self.db_patch.start()
        conn = auth.get_db()
        try:
            conn.execute(
                "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL)"
            )
            conn.execute("INSERT INTO users (id, username) VALUES (1, 'tester')")
            conn.execute("INSERT INTO users (id, username) VALUES (2, 'tester2')")
            conn.commit()
        finally:
            conn.close()
        session_store.init_sessions_db()

    def tearDown(self) -> None:
        self.db_patch.stop()
        self.temp_dir.cleanup()

class BlobRefTest(SessionStoreV3Test):
    def test_add_and_list_blob_ref(self) -> None:
        session_store.create_session(1, "t", session_id="sess-blob")
        session_store.add_blob_ref("sess-blob", "a" * 64, "task.zip", 1234)
        refs = session_store.list_blob_refs("sess-blob")
        self.assertEqual(len(refs), 1)
        self.assertEqual(refs[0]["sha256"], "a" * 64)
        self.assertEqual(refs[0]["original_name"], "task.zip")
        self.assertEqual(refs[0]["size"], 1234)

    def test_add_same_blob_twice_is_idempotent(self) -> None:
        session_store.create_session(1, "t", session_id="sess-idem")
        session_store.add_blob_ref("sess-idem", "b" * 64, "x.bin")
        session_store.add_blob_ref("sess-idem", "b" * 64, "x.bin")
        self.assertEqual(len(session_store.list_blob_refs("sess-idem")), 1)

class DeleteSessionBlobSemanticsTest(SessionStoreV3Test):
    def test_delete_returns_orphaned_blob_when_last_reference_removed(self) -> None:
        session_store.create_session(1, "t", session_id="sess-own")
        session_store.add_blob_ref("sess-own", "c" * 64, "only.bin", 5)
        orphaned = session_store.delete_session("sess-own")
        self.assertEqual(orphaned, ["c" * 64])
        self.assertIsNone(session_store.get_session("sess-own"))

    def test_shared_blob_survives_first_delete(self) -> None:
        """两个会话共享 blob：删除其一不得产生孤儿，第二个删除才孤儿。"""
        session_store.create_session(1, "t", session_id="sess-a")
        session_store.create_session(1, "t", session_id="sess-b")
        session_store.add_blob_ref("sess-a", "d" * 64, "shared.zip", 9)
        session_store.add_blob_ref("sess-b", "d" * 64, "shared.zip", 9)

        orphaned_a = session_store.delete_session("sess-a")
        self.assertEqual(orphaned_a, [], "共享 blob 仍有引用，不得列为孤儿")
        # 会话 B 的引用仍在
        self.assertEqual(len(session_store.list_blob_refs("sess-b")), 1)

        orphaned_b = session_store.delete_session("sess-b")
        self.assertEqual(orphaned_b, ["d" * 64], "最后一个引用删除后才孤儿")

    def test_delete_cleans_all_session_data(self) -> None:
        session_store.create_session(1, "t", session_id="sess-full")
        session_store.add_message("sess-full", "agent", "内容")
        session_store.upsert_stream_snapshot("sess-full", "r1", "b1", "Recon", "text", "x")
        session_store.add_blob_ref("sess-full", "e" * 64, "f", 1)

        session_store.delete_session("sess-full")

        self.assertEqual(session_store.get_messages("sess-full"), [])
        self.assertEqual(session_store.get_stream_snapshots("sess-full"), [])
        self.assertEqual(session_store.list_blob_refs("sess-full"), [])
        self.assertIsNone(session_store.get_session("sess-full"))

class SessionWorkspaceFieldsTest(SessionStoreV3Test):
    def test_new_fields_exist_with_defaults(self) -> None:
        session_store.create_session(1, "t", session_id="sess-fields")
        row = session_store.get_session("sess-fields")
        self.assertEqual(row["workspace_id"], "")
        self.assertEqual(row["workspace_version"], 0)
        self.assertEqual(row["resume_status"], "fresh")
        self.assertEqual(row["checkpoint_seq"], 0)

    def test_update_workspace_fields_via_whitelist(self) -> None:
        session_store.create_session(1, "t", session_id="sess-update")
        session_store.update_session(
            "sess-update",
            workspace_id="u1-sess-update",
            workspace_version=2,
            resume_status="resumable",
            checkpoint_seq=7,
        )
        row = session_store.get_session("sess-update")
        self.assertEqual(row["workspace_id"], "u1-sess-update")
        self.assertEqual(row["workspace_version"], 2)
        self.assertEqual(row["resume_status"], "resumable")
        self.assertEqual(row["checkpoint_seq"], 7)

    def test_legacy_schema_migration_adds_columns(self) -> None:
        """旧库（无 v3 列）init_sessions_db() 后自动补列。"""
        # 模拟旧 schema：先删掉新列再调用 init 迁移
        conn = auth.get_db()
        try:
            conn.execute("ALTER TABLE sessions DROP COLUMN workspace_id")
            conn.execute("ALTER TABLE sessions DROP COLUMN workspace_version")
            conn.execute("ALTER TABLE sessions DROP COLUMN resume_status")
            conn.execute("ALTER TABLE sessions DROP COLUMN checkpoint_seq")
            conn.execute("ALTER TABLE sessions DROP COLUMN pending_scope_approval")
            conn.execute("ALTER TABLE sessions DROP COLUMN pending_exploitation_approval")
            conn.commit()
        finally:
            conn.close()
        session_store.init_sessions_db()
        session_store.create_session(1, "t", session_id="sess-legacy")
        row = session_store.get_session("sess-legacy")
        self.assertEqual(row["workspace_id"], "")
        self.assertEqual(row["resume_status"], "fresh")
        self.assertIsNone(row["pending_scope_approval"])
        self.assertIsNone(row["pending_exploitation_approval"])


# ── 来源: test_session_store_performance.py — SQLite batch persistence and cursor pagination regression tests. ──

class SessionStorePerformanceTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_patch = patch.object(
            auth,
            "DB_PATH",
            Path(self.temp_dir.name) / "sessions.db",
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
        session_store.create_session(1, "127.0.0.1", session_id="page-test")

    def tearDown(self) -> None:
        self.db_patch.stop()
        self.temp_dir.cleanup()

    def test_latest_history_and_before_cursor(self) -> None:
        for index in range(1, 6):
            session_store.add_message("page-test", "agent", f"消息 {index}")

        latest, _, has_more = session_store.get_history_page(
            "page-test", limit=2,
        )
        self.assertEqual([row["seq"] for row in latest], [4, 5])
        self.assertTrue(has_more)

        older, _, has_more = session_store.get_history_page(
            "page-test", before_seq=4, limit=2, include_snapshots=False,
        )
        self.assertEqual([row["seq"] for row in older], [2, 3])
        self.assertTrue(has_more)

        oldest, _, has_more = session_store.get_history_page(
            "page-test", before_seq=2, limit=2, include_snapshots=False,
        )
        self.assertEqual([row["seq"] for row in oldest], [1])
        self.assertFalse(has_more)

    def test_batch_assigns_ordered_sequences_and_updates_snapshot(self) -> None:
        results = session_store.apply_persistence_batch([
            {
                "type": "message", "session_id": "page-test",
                "role": "agent", "content": "A", "event_type": "text_end",
                "agent_name": "Brain",
            },
            {
                "type": "snapshot_upsert", "session_id": "page-test",
                "block_id": "b1", "agent_name": "Brain",
                "stream_type": "text", "content": "未完成",
            },
            {
                "type": "message", "session_id": "page-test",
                "role": "agent", "content": "B", "event_type": "text_end",
                "agent_name": "Brain",
            },
        ])
        self.assertEqual(results, [1, None, 2])
        messages, snapshots, _ = session_store.get_history_page(
            "page-test", limit=10,
        )
        self.assertEqual([row["content"] for row in messages], ["A", "B"])
        self.assertEqual(snapshots[0]["content"], "未完成")

    def test_parallel_writers_are_serialized_without_lock_errors(self) -> None:
        with ThreadPoolExecutor(max_workers=8) as executor:
            futures = [
                executor.submit(
                    session_store.add_message,
                    "page-test",
                    "agent",
                    f"并发消息 {index}",
                )
                for index in range(40)
            ]
            sequences = [future.result() for future in futures]

        self.assertEqual(sorted(sequences), list(range(1, 41)))
        messages = session_store.get_all_messages("page-test")
        self.assertEqual(len(messages), 40)
        self.assertEqual([row["seq"] for row in messages], list(range(1, 41)))


# ── 来源: test_taskstate_v3.py — TaskState v0.3.0 扩展测试：CANCELLED 终态、新字段、load/迁移/损坏检测/checkpoint。 ──

class CancelledTerminalTest(unittest.TestCase):
    def test_cancelled_is_terminal(self) -> None:
        mission = MissionState(target="t", goal="g", authorized=True)
        mission.transition(Phase.CANCELLED, "用户取消")
        self.assertEqual(mission.phase, Phase.CANCELLED)
        # 终态不可再迁移
        with self.assertRaises(ValueError):
            mission.transition(Phase.COMPLETED, "不能从取消恢复")

    def test_cancelled_reachable_from_any_active_phase(self) -> None:
        for phase in (
            Phase.PLANNING,
            Phase.RECON,
            Phase.ANALYSIS,
            Phase.EXPLOITATION,
            Phase.POST_EXPLOITATION,
        ):
            mission = MissionState(target="t", goal="g", authorized=True)
            mission.phase = phase
            mission.transition(Phase.CANCELLED, "取消")
            self.assertEqual(mission.phase, Phase.CANCELLED)

class MissionStateFieldsTest(unittest.TestCase):
    def test_v3_defaults(self) -> None:
        mission = MissionState(target="t", goal="g", authorized=True)
        self.assertEqual(mission.workspace_id, "")
        self.assertEqual(mission.checkpoint_seq, 0)
        self.assertEqual(mission.resume_status, "fresh")
        self.assertIsNone(mission.active_plan_item)
        self.assertIsNone(mission.pending_action)
        self.assertEqual(mission.last_action_fingerprint, "")
        self.assertEqual(mission.retry_counters, {})
        self.assertEqual(mission.agent_context_refs, {})
        self.assertEqual(mission.scope_approval_status, "not_required")
        self.assertEqual(mission.declared_scope, {})

    def test_plan_status_interrupted_is_representable(self) -> None:
        mission = MissionState(target="t", goal="g", authorized=True)
        mission.plan_items.append(
            {"id": "p1", "content": "侦察", "phase": "recon",
             "status": "interrupted", "evidence": [], "origin": "brain"},
        )
        self.assertEqual(mission.plan_items[0]["status"], "interrupted")

class MissionStoreRoundTripTest(unittest.TestCase):
    def _store(self) -> tuple[MissionStore, Path]:
        path = Path(tempfile.mkdtemp(prefix="lingshu-store-")) / "mission.json"
        return MissionStore(path), path

    def test_save_then_load_roundtrip(self) -> None:
        store, _ = self._store()
        mission = MissionState(
            target="127.0.0.1:8080",
            goal="获取 Flag",
            authorized=True,
            session_id="abc",
        )
        mission.workspace_id = "u7-abc"
        mission.resume_status = "running"
        mission.checkpoint_seq = 3
        mission.record("Brain", "plan_drafted", items=2)
        store.save(mission)

        loaded = store.load()
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.target, "127.0.0.1:8080")
        self.assertEqual(loaded.workspace_id, "u7-abc")
        self.assertEqual(loaded.resume_status, "running")
        self.assertEqual(loaded.checkpoint_seq, 3)
        self.assertEqual(loaded.phase, Phase.PLANNING)
        self.assertEqual(len(loaded.events), 1)

    def test_load_missing_file_returns_none(self) -> None:
        store, _ = self._store()
        self.assertIsNone(store.load())

    def test_load_migrates_legacy_v1_file(self) -> None:
        """v1 旧文件（无 v2/v3 字段）也能读，缺字段用默认值补齐。"""
        store, path = self._store()
        legacy = {
            "target": "example.invalid",
            "goal": "获取 Flag",
            "authorized": True,
            "phase": "recon",
            "plan": "旧计划",
            "findings": [],
            "attack_chain": [],
            "flag": None,
            "success": None,
            "summary": "",
            "created_at": "2026-01-01T00:00:00+08:00",
            "updated_at": "2026-01-01T00:00:00+08:00",
            "events": [],
            "session_id": "",
            "title": "",
        }
        path.write_text(json.dumps(legacy, ensure_ascii=False), encoding="utf-8")

        loaded = store.load()
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.phase, Phase.RECON)
        self.assertEqual(loaded.workspace_id, "")  # v3 默认值
        self.assertEqual(loaded.resume_status, "fresh")
        self.assertEqual(loaded.scope_approval_status, "not_required")
        self.assertEqual(loaded.plan_items, [])  # v2 默认值

class MissionStoreCorruptionTest(unittest.TestCase):
    def _store(self, content: str) -> tuple[MissionStore, Path]:
        path = Path(tempfile.mkdtemp(prefix="lingshu-corrupt-")) / "mission.json"
        path.write_text(content, encoding="utf-8")
        return MissionStore(path), path

    def test_invalid_json_raises(self) -> None:
        store, _ = self._store("{ not json")
        with self.assertRaises(MissionStoreCorruptedError):
            store.load()

    def test_non_dict_root_raises(self) -> None:
        store, _ = self._store("[1, 2, 3]")
        with self.assertRaises(MissionStoreCorruptedError):
            store.load()

    def test_missing_required_field_raises(self) -> None:
        store, _ = self._store(json.dumps({"goal": "g", "authorized": True}))
        with self.assertRaises(MissionStoreCorruptedError) as ctx:
            store.load()
        self.assertIn("target", str(ctx.exception))

    def test_invalid_phase_raises(self) -> None:
        store, _ = self._store(
            json.dumps(
                {"target": "t", "goal": "g", "authorized": True,
                 "phase": "not-a-phase"},
            ),
        )
        with self.assertRaises(MissionStoreCorruptedError):
            store.load()

class CheckpointTest(unittest.TestCase):
    def test_checkpoint_increments_seq_and_writes_file(self) -> None:
        store, _ = MissionStore(
            Path(tempfile.mkdtemp(prefix="lingshu-cp-")) / "mission.json",
        ), None
        checkpoint_target = (
            Path(tempfile.mkdtemp(prefix="lingshu-cp-dst-")) / "checkpoint.json"
        )
        mission = MissionState(target="t", goal="g", authorized=True)

        target = store.checkpoint(mission, "侦察完成", checkpoint_target)

        self.assertTrue(target.is_file())
        self.assertEqual(mission.checkpoint_seq, 1)
        self.assertEqual(mission.resume_status, "running")
        data = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual(data["checkpoint_seq"], 1)
        self.assertEqual(data["resume_status"], "running")
        self.assertIn("schema_version", data)

    def test_checkpoint_keeps_terminal_status(self) -> None:
        store = MissionStore(Path(tempfile.mkdtemp()) / "mission.json")
        checkpoint_target = Path(tempfile.mkdtemp()) / "checkpoint.json"
        mission = MissionState(target="t", goal="g", authorized=True)
        mission.transition(Phase.RECON, "开始侦察")
        mission.transition(Phase.ANALYSIS, "侦察完成")
        mission.transition(Phase.COMPLETED, "拿到 Flag")
        mission.resume_status = "terminal"

        store.checkpoint(mission, "终态", checkpoint_target)

        data = json.loads(checkpoint_target.read_text(encoding="utf-8"))
        self.assertEqual(data["resume_status"], "terminal")
        self.assertEqual(data["phase"], "completed")


# ── 来源: test_audit_chain.py — 审计链哈希测试：单调序号、previous_hash/event_hash、篡改检测、legacy 兼容。 ──
#    
#    覆盖计划验收项：
#    - 审计测试：更新计划后历史 plan_item_added 不变化；篡改事件导致 hash 校验失败。

class AuditChainTest(unittest.TestCase):
    def test_chain_is_monotonic_and_linked(self) -> None:
        mission = MissionState(target="t", goal="g", authorized=True)
        mission.record("Brain", "plan_drafted", items=2)
        mission.record("Orchestrator", "phase_transition", previous="planning", current="recon")

        events = mission.events
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0].seq, 1)
        self.assertEqual(events[1].seq, 2)
        # 链式：后一条的 previous_hash 是前一条的 event_hash
        self.assertEqual(events[1].previous_hash, events[0].event_hash)
        # 首条的 previous_hash 是创世锚
        self.assertTrue(events[0].previous_hash)

        ok, bad = verify_audit_chain(events)
        self.assertTrue(ok)
        self.assertEqual(bad, 0)

    def test_tampered_event_fails_verification(self) -> None:
        mission = MissionState(target="t", goal="g", authorized=True)
        mission.record("Brain", "plan_drafted", items=2)
        mission.record("Orchestrator", "phase_transition")

        # 篡改第一条事件的 details（模拟写入后修改/攻击）
        mission.events[0].details["items"] = 999
        ok, bad = verify_audit_chain(mission.events)
        self.assertFalse(ok)
        self.assertEqual(bad, 1)

    def test_breaking_link_fails_verification(self) -> None:
        mission = MissionState(target="t", goal="g", authorized=True)
        mission.record("Brain", "a")
        mission.record("Brain", "b")
        mission.record("Brain", "c")
        # 删除中间事件 → 链接断裂
        del mission.events[1]
        ok, bad = verify_audit_chain(mission.events)
        self.assertFalse(ok)

    def test_details_deepcopied_on_record(self) -> None:
        mission = MissionState(target="t", goal="g", authorized=True)
        details = {"nested": {"value": 1}}
        mission.record("Brain", "x", **details)
        details["nested"]["value"] = 2  # 调用方后续修改
        self.assertEqual(mission.events[0].details["nested"]["value"], 1)
        self.assertTrue(verify_audit_chain(mission.events)[0])

    def test_legacy_events_are_skipped(self) -> None:
        """旧事件（无 event_hash）作为 legacy 保留，不校验也不回写。"""
        legacy = [
            AuditEvent(timestamp="2026-01-01T00:00:00+08:00", actor="system",
                       action="mission_created", phase="planning", details={}),
            AuditEvent(timestamp="2026-01-01T00:00:01+08:00", actor="Brain",
                       action="plan_drafted", phase="planning", details={}),
        ]
        ok, bad = verify_audit_chain(legacy)
        self.assertTrue(ok)
        self.assertEqual(bad, 0)

    def test_mixed_legacy_and_hashed(self) -> None:
        mission = MissionState(target="t", goal="g", authorized=True)
        # 注入一条 legacy 事件再追加哈希事件
        mission.events.append(
            AuditEvent(timestamp="old", actor="system", action="legacy",
                       phase="planning", details={}),
        )
        mission.record("Brain", "new_event")
        ok, _ = verify_audit_chain(mission.events)
        self.assertTrue(ok)

class AuditChainPersistenceTest(unittest.TestCase):
    def test_roundtrip_preserves_hashes(self) -> None:
        path = Path(tempfile.mkdtemp(prefix="lingshu-audit-")) / "mission.json"
        store = MissionStore(path)
        mission = MissionState(target="t", goal="g", authorized=True)
        mission.record("Brain", "plan_drafted", items=3)
        mission.record("Orchestrator", "phase_transition")
        store.save(mission)

        loaded = store.load()
        self.assertIsInstance(loaded.events[0], AuditEvent)
        self.assertEqual(loaded.events[0].seq, 1)
        self.assertEqual(loaded.events[1].previous_hash, loaded.events[0].event_hash)
        ok, bad = verify_audit_chain(loaded.events)
        self.assertTrue(ok)
        self.assertEqual(bad, 0)

    def test_tampered_persisted_file_fails_verification(self) -> None:
        path = Path(tempfile.mkdtemp(prefix="lingshu-audit-")) / "mission.json"
        store = MissionStore(path)
        mission = MissionState(target="t", goal="g", authorized=True)
        mission.record("Brain", "plan_drafted")
        store.save(mission)

        # 直接篡改磁盘 JSON 中的 details
        data = json.loads(path.read_text(encoding="utf-8"))
        data["events"][0]["details"]["tampered"] = True
        path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")

        loaded = store.load()
        ok, bad = verify_audit_chain(loaded.events)
        self.assertFalse(ok)
        self.assertEqual(bad, 1)


# ── 来源: test_retention.py — 任务数据保留策略测试（core/retention.py）。 ──
#    
#    覆盖三条安全边界，它们中任意一条失守都会造成不可逆的数据损失：
#    - 终态会话超期才可清理；active/interrupted 与每用户最近 N 个恒受保护；
#    - 清理是「搬进 trash」而非直接删除，且搬移后 mtime 刷新（撤回窗口真实存在）；
#    - 孤儿会话收敛只改投影状态，phase 不动，resume 才不会失效。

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
