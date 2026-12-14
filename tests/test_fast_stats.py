"""快速模式执行统计：轮次必须真实计入 attempts，token 用量按会话聚合。"""
from __future__ import annotations

import unittest

from core.TaskState import MissionState, Phase


class FastAttemptRecordingTest(unittest.TestCase):
    """Captain 的 spawn_expert 此前只写审计、不建 Attempt → 「轮次」恒为 0。"""

    def _mission(self) -> MissionState:
        mission = MissionState(
            target="http://1.2.3.4:8080", goal="获取 Flag", authorized=True,
            mission_mode="ctf", session_id="sess-fast",
        )
        mission.transition(Phase.RECON, "快速模式跳过战略规划")
        mission.transition(Phase.ANALYSIS, "快速模式直接进入执行")
        return mission

    def test_begin_and_finish_attempt_counts_as_round(self) -> None:
        mission = self._mission()
        attempt = mission.begin_attempt("attack", "Attack - 攻击手", mission.target,
                                        {"objective": "验证 SQL 注入"})
        self.assertEqual(len(mission.attempts), 1)
        self.assertEqual(attempt.id, "a1")
        mission.finish_attempt(attempt, "success", "拿到 flag",
                               information_gain="high")
        self.assertEqual(mission.attempts[0].status, "success")
        self.assertEqual(mission.attempts[0].information_gain, "high")

    def test_multiple_dispatches_accumulate(self) -> None:
        mission = self._mission()
        for role in ("attack", "reverse", "attack"):
            attempt = mission.begin_attempt(role, f"{role} agent", mission.target)
            mission.finish_attempt(attempt, "success", "报告", information_gain="medium")
        self.assertEqual(len(mission.attempts), 3)
        self.assertEqual([a.action_type for a in mission.attempts],
                         ["attack", "reverse", "attack"])

    def test_failure_attempt_recorded(self) -> None:
        mission = self._mission()
        attempt = mission.begin_attempt("attack", "Attack", mission.target)
        mission.finish_attempt(attempt, "failure", "专家执行失败: timeout")
        self.assertEqual(mission.attempts[0].status, "failure")


if __name__ == "__main__":
    unittest.main()
