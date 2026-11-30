"""finding/attack_step → asset/endpoint 精确锚点：字段写入、旧任务兼容、端点登记返回值。"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from agent.Orchestrator import _register_endpoints
from core.TaskState import MissionState, MissionStore


def _mission() -> MissionState:
    mission = MissionState(target="10.0.0.5", goal="锚点测试", authorized=True)
    mission.target_spec = {"host": "10.0.0.5", "kind": "network"}
    return mission


class AttackStepAnchorTest(unittest.TestCase):
    def test_anchors_written_when_present(self) -> None:
        mission = _mission()
        mission.add_attack_step(
            "验证 /admin 弱口令", "报告正文", "Apache", "CVE-2024-0001",
            evidence_id="e1",
            endpoint_ids=["ep1", "ep2"], asset_ids=["as1"],
            attempt_id="a3", anchor_source="report_extract",
        )
        step = mission.attack_chain[-1]
        self.assertEqual(step["endpoint_ids"], ["ep1", "ep2"])
        self.assertEqual(step["asset_ids"], ["as1"])
        self.assertEqual(step["attempt_id"], "a3")
        self.assertEqual(step["anchor_source"], "report_extract")
        self.assertEqual(step["evidence_id"], "e1")

    def test_no_anchor_keys_when_absent(self) -> None:
        mission = _mission()
        mission.add_attack_step("普通步骤", "报告")
        step = mission.attack_chain[-1]
        for key in ("endpoint_ids", "asset_ids", "attempt_id", "anchor_source"):
            self.assertNotIn(key, step, msg=f"空锚点不应写键：{key}")

    def test_empty_lists_are_not_written(self) -> None:
        mission = _mission()
        mission.add_attack_step("步骤", "报告", endpoint_ids=[], asset_ids=[])
        step = mission.attack_chain[-1]
        self.assertNotIn("endpoint_ids", step)
        self.assertNotIn("asset_ids", step)


class FindingAnchorTest(unittest.TestCase):
    def test_finding_mirrors_anchors(self) -> None:
        mission = _mission()
        mission.add_finding(
            "Mike", "发现报告", evidence_id="e2",
            endpoint_ids=["ep9"], asset_ids=[], attempt_id="a1",
            anchor_source="report_extract",
        )
        entry = mission.findings[-1]
        self.assertEqual(entry["evidence_id"], "e2")
        self.assertEqual(entry["endpoint_ids"], ["ep9"])
        self.assertEqual(entry["attempt_id"], "a1")
        self.assertNotIn("asset_ids", entry)


class RegisterEndpointsReturnTest(unittest.TestCase):
    def test_returns_endpoint_records_with_stable_ids(self) -> None:
        mission = _mission()
        report = "观测到 GET /admin 返回 200，另有 POST /api/login 返回 401。"
        records = _register_endpoints(
            mission, report, source="recon", evidence_id="",
        )
        self.assertTrue(records, "应至少抽出一个端点")
        self.assertTrue(all(getattr(record, "id", "") for record in records))
        self.assertEqual(len(mission.endpoints), len(records))

        # 同一份报告再登记：合并到既有记录，id 稳定，不新增
        again = _register_endpoints(mission, report, source="recon", evidence_id="")
        self.assertEqual([record.id for record in again], [record.id for record in records])
        self.assertEqual(len(mission.endpoints), len(records))


class LegacyCompatibilityTest(unittest.TestCase):
    def test_old_mission_json_without_anchors_loads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "legacy.json"
            path.write_text(json.dumps({
                "target": "10.0.0.5", "goal": "旧任务", "authorized": True,
                "phase": "completed",
                "findings": [{"timestamp": "2026-01-01T00:00:00+08:00",
                              "source": "Recon", "report": "旧报告"}],
                "attack_chain": [{"timestamp": "2026-01-01T00:00:00+08:00",
                                  "objective": "旧步骤", "report": "旧正文"}],
            }, ensure_ascii=False), encoding="utf-8")
            mission = MissionStore(path).load()
            self.assertIsNotNone(mission)
            assert mission is not None
            self.assertNotIn("endpoint_ids", mission.attack_chain[0])
            self.assertEqual(mission.judge_decisions, [])

    def test_judge_decisions_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = MissionStore(Path(tmp) / "mission.json")
            mission = _mission()
            mission.judge_decisions = [
                {"decision": "deny", "rule": "persistence", "reason": "cron"},
            ]
            store.save(mission)
            loaded = store.load()
            assert loaded is not None
            self.assertEqual(loaded.judge_decisions[0]["rule"], "persistence")


if __name__ == "__main__":
    unittest.main()
