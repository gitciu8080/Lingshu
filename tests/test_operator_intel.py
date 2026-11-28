"""操作员情报登记（e9e3310f 复盘）：情报必须有自己的 Evidence。

2026-11-28 会话 e9e3310f：操作员在首轮侦察期间插话，run_mission 走
「情报到达 → 降级继续」分支时直接 add_fact(..., [])，被 Fact 的证据不变量
拦下抛 ValueError，整单以「任务异常」收尾。本用例锁住两件事：

- 救任务的路径必须真的能登记情报（先 Evidence 后 Fact）；
- 证据不变量本身不能被放宽。
"""

from __future__ import annotations

import unittest

import main
from core.TaskState import MissionState, Phase


class OperatorIntelRecordingTest(unittest.TestCase):
    def setUp(self) -> None:
        self.mission = MissionState(
            target="10.0.0.5", goal="探测目标开放端口", authorized=True,
        )

    def test_intel_is_recorded_as_evidence_backed_fact(self) -> None:
        evidence_id = main._record_operator_intel(
            self.mission, "目标已开放 8080，疑似 Tomcat 管理端",
        )

        self.assertEqual(len(self.mission.evidence_records), 1)
        evidence = self.mission.evidence_records[0]
        self.assertEqual(evidence.id, evidence_id)
        self.assertEqual(evidence.source, "operator")
        self.assertEqual(evidence.kind, "operator_intel")
        self.assertIn("Tomcat", evidence.summary)

        self.assertEqual(len(self.mission.facts), 1)
        fact = self.mission.facts[0]
        self.assertEqual(fact.evidence_ids, [evidence_id])
        self.assertEqual(fact.source, "operator")

    def test_intel_fact_enters_audit_chain(self) -> None:
        main._record_operator_intel(self.mission, "情报一")
        actions = [event.action for event in self.mission.events]
        self.assertIn("evidence_added", actions)
        self.assertIn("fact_added", actions)

    def test_empty_evidence_still_rejected_for_other_callers(self) -> None:
        with self.assertRaises(ValueError):
            self.mission.add_fact("无证据支撑的事实", "operator", [])

    def test_phase_is_untouched_by_intel_recording(self) -> None:
        before = self.mission.phase
        main._record_operator_intel(self.mission, "情报二")
        self.assertEqual(self.mission.phase, before)
        self.assertNotEqual(self.mission.phase, Phase.FAILED)


if __name__ == "__main__":
    unittest.main()
