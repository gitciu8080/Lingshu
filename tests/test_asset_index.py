"""跨任务资产索引：写入去重、用户隔离、脱敏、回填幂等。"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core import auth
from core import asset_index as ai


def _mission(**overrides):
    payload = {
        "target": "10.0.0.5",
        "assets": [
            {
                "id": "as1", "host": "10.0.0.5", "port": 22, "service": "ssh OpenSSH",
                "source": "recon", "evidence_ids": ["e1"], "confidence": 0.9,
                "first_seen": "2026-11-01T10:00:00+08:00",
                "last_seen": "2026-11-01T10:00:00+08:00",
            },
            {
                "id": "as2", "host": "10.0.0.5", "port": 8080, "service": "http Uvicorn",
                "source": "recon", "evidence_ids": [], "confidence": 0.7,
                "first_seen": "2026-11-01T10:00:00+08:00",
                "last_seen": "2026-11-01T10:00:00+08:00",
            },
        ],
        "endpoints": [
            {
                "id": "ep1", "host": "10.0.0.5", "port": 8080, "scheme": "http",
                "path": "/admin", "method": "GET", "status": 200, "title": "后台",
                "source": "recon", "evidence_ids": ["e1"],
                "first_seen": "2026-11-01T10:00:00+08:00",
                "last_seen": "2026-11-01T10:00:00+08:00",
            },
            {
                "id": "ep2", "host": "10.0.0.5", "port": 8080, "scheme": "http",
                "path": "/legacy.evil.example.com/x", "method": "GET",
                "status": None, "title": "", "source": "recon", "evidence_ids": [],
            },
        ],
        "attack_chain": [
            {
                "timestamp": "2026-11-01T10:05:00+08:00",
                "objective": "/admin 弱口令验证",
                "report": "验证通过",
                "service": "Apache 2.4.7",
                "cve": "",
                "evidence_id": "e2",
            },
        ],
        "evidence_records": [
            {"id": "e2", "kind": "attack_report", "verification": {"status": "verified"}},
        ],
    }
    payload.update(overrides)
    return payload


class AssetIndexTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._patch = patch.object(auth, "DB_PATH", Path(self._tmp.name) / "test.db")
        self._patch.start()
        ai.init_asset_index()

    def tearDown(self) -> None:
        self._patch.stop()
        self._tmp.cleanup()

    def test_index_and_prior_context(self) -> None:
        counts = ai.index_mission("sess-a", _mission(), user_id=7)
        self.assertEqual(counts, {"assets": 2, "endpoints": 2, "findings": 1})

        context = ai.prior_context(7, "10.0.0.5")
        self.assertIn("10.0.0.5", context)              # 当前目标原样保留
        self.assertIn("22/ssh", context)
        self.assertIn("8080/http", context)
        self.assertIn("/admin", context)
        self.assertIn("已验证", context)                 # 历史漏洞验证状态
        self.assertLessEqual(len(context), ai._PRIOR_CONTEXT_MAX_CHARS)

    def test_user_isolation(self) -> None:
        ai.index_mission("sess-a", _mission(), user_id=7)
        self.assertEqual(ai.prior_context(8, "10.0.0.5"), "")
        self.assertTrue(ai.prior_context(7, "10.0.0.5"))

    def test_other_domains_are_redacted(self) -> None:
        ai.index_mission("sess-a", _mission(), user_id=7)
        context = ai.prior_context(7, "10.0.0.5")
        self.assertNotIn("evil.example.com", context)
        self.assertIn("[已脱敏域名]", context)

    def test_upsert_merges_and_keeps_first_seen(self) -> None:
        ai.index_mission("sess-a", _mission(), user_id=7)
        again = _mission()
        again["assets"][0]["last_seen"] = "2026-11-20T10:00:00+08:00"
        again["assets"][0]["service"] = "ssh OpenSSH 10.2"
        ai.index_mission("sess-b", again, user_id=7)

        stats = ai.index_stats(7)
        self.assertEqual(stats["assets"], 2)          # 同键合并，不新增

        conn = auth.get_db()
        try:
            row = conn.execute(
                "SELECT first_seen, last_seen, session_refs FROM asset_index "
                "WHERE user_id = 7 AND port = 22",
            ).fetchone()
        finally:
            conn.close()
        self.assertEqual(row["first_seen"], "2026-11-01T10:00:00+08:00")
        self.assertEqual(row["last_seen"], "2026-11-20T10:00:00+08:00")
        refs = json.loads(row["session_refs"])
        self.assertEqual(refs, ["sess-a", "sess-b"])

    def test_index_mission_tolerates_bad_payload(self) -> None:
        self.assertEqual(
            ai.index_mission("sess-x", None), {"assets": 0, "endpoints": 0, "findings": 0},
        )
        counts = ai.index_mission("sess-y", {"assets": [None, {"host": ""}]}, user_id=1)
        self.assertEqual(counts["assets"], 0)

    def test_backfill_skips_unchanged(self) -> None:
        sessions = Path(self._tmp.name) / "sessions"
        sessions.mkdir()
        (sessions / "sess-a.json").write_text(
            json.dumps(_mission(), ensure_ascii=False), encoding="utf-8",
        )
        first = ai.backfill(sessions)
        self.assertEqual(first["files"], 1)
        self.assertEqual(first["indexed"], 1)

        second = ai.backfill(sessions)
        self.assertEqual(second["skipped"], 1)
        self.assertEqual(second["indexed"], 0)

        forced = ai.backfill(sessions, force=True)
        self.assertEqual(forced["indexed"], 1)


if __name__ == "__main__":
    unittest.main()
