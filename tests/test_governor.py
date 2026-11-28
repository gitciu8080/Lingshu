"""governor：派工前置条件的机器可检部分。

这些规则此前只写在 ORCHESTRATOR.md 里靠模型自觉。把它们做成纯函数，
才能保证"模型跳步也拦得住"，并且可以被未来的常驻 Runner 复用。
"""
from __future__ import annotations

import unittest

from agent import governor
from core.TaskState import MissionState, Phase


def _mission(phase: Phase = Phase.ANALYSIS) -> MissionState:
    mission = MissionState(target="10.0.0.5", goal="研判", authorized=True)
    if phase in {Phase.ANALYSIS, Phase.COMPLETED, Phase.FAILED}:
        mission.transition(Phase.RECON, "recon")
        mission.transition(Phase.ANALYSIS, "analysis")
    if phase in {Phase.COMPLETED, Phase.FAILED}:
        mission.transition(phase, "done")
    return mission


class DispatchCheckTest(unittest.TestCase):
    ROLES = ("recon", "attack", "reverse", "hunt", "detect")

    def test_terminal_mission_rejects_all_dispatch(self) -> None:
        for phase in (Phase.COMPLETED, Phase.FAILED):
            reason = governor.check_dispatch(
                _mission(phase), "hunt", "查日志", available_roles=self.ROLES,
            )
            self.assertIsNotNone(reason)
            self.assertIn("终态", reason)

    def test_empty_objective_rejected(self) -> None:
        reason = governor.check_dispatch(
            _mission(), "hunt", "   ", available_roles=self.ROLES,
        )
        self.assertIn("objective", reason)

    def test_oversized_objective_rejected(self) -> None:
        reason = governor.check_dispatch(
            _mission(), "hunt", "x" * (governor.MAX_OBJECTIVE_CHARS + 1),
            available_roles=self.ROLES,
        )
        self.assertIn("过长", reason)

    def test_unknown_role_lists_available(self) -> None:
        reason = governor.check_dispatch(
            _mission(), "nope", "看看", available_roles=self.ROLES,
        )
        self.assertIn("未知角色", reason)
        self.assertIn("hunt", reason)

    def test_attack_requires_exploitation_approval(self) -> None:
        mission = _mission()
        reason = governor.check_dispatch(
            mission, "attack", "验证注入", available_roles=self.ROLES,
        )
        self.assertIn("审批", reason)

        mission.exploitation_approved = True
        self.assertIsNone(
            governor.check_dispatch(
                mission, "attack", "验证注入", available_roles=self.ROLES,
            ),
        )

    def test_read_only_roles_pass_without_approval(self) -> None:
        for role in ("hunt", "detect", "recon", "reverse"):
            self.assertIsNone(
                governor.check_dispatch(
                    _mission(), role, "只看不改", available_roles=self.ROLES,
                ),
                role,
            )


class PlanItemCheckTest(unittest.TestCase):
    def test_empty_id_passes(self) -> None:
        self.assertIsNone(governor.check_plan_item(_mission(), ""))

    def test_unknown_id_lists_existing(self) -> None:
        mission = _mission()
        mission.plan_items = [{"id": "p1", "status": "pending"}]
        reason = governor.check_plan_item(mission, "p9")
        self.assertIn("不存在", reason)
        self.assertIn("p1", reason)

    def test_completed_item_cannot_be_redispatched(self) -> None:
        mission = _mission()
        mission.plan_items = [{"id": "p1", "status": "completed"}]
        reason = governor.check_plan_item(mission, "p1")
        self.assertIn("已完成", reason)

    def test_pending_item_passes(self) -> None:
        mission = _mission()
        mission.plan_items = [{"id": "p1", "status": "pending"}]
        self.assertIsNone(governor.check_plan_item(mission, "p1"))


if __name__ == "__main__":
    unittest.main()
