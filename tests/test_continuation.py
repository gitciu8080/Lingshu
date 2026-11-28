"""对话式续跑（M1 v1）回归：终态重开与参数契约。

设计要点：终态迁移表故意禁止回到工作阶段，正常流程绝不能把已完成任务改判成
运行中；对话式续跑是受控例外，只能由 `MissionState.reopen` 打开并留审计事件。
"""
from __future__ import annotations

import inspect
import unittest

from core.TaskState import MissionState, Phase


def _terminal_mission(**kwargs) -> MissionState:
    mission = MissionState(
        target="10.0.0.5", goal="探测", authorized=True, **kwargs,
    )
    mission.transition(Phase.RECON, "recon")
    mission.transition(Phase.ANALYSIS, "analysis")
    mission.success = True
    mission.summary = "已完成"
    mission.flag = "flag{kept}"
    mission.transition(Phase.COMPLETED, "done")
    return mission


class MissionReopenTest(unittest.TestCase):
    def test_reopen_completed_mission_returns_to_analysis(self) -> None:
        mission = _terminal_mission()

        self.assertTrue(mission.reopen("操作员新消息续跑"))
        self.assertEqual(mission.phase, Phase.ANALYSIS)
        self.assertIsNone(mission.success, "重开后 success 必须复位")
        self.assertEqual(mission.summary, "", "重开后旧结论不再作为终态摘要")
        self.assertEqual(mission.flag, "flag{kept}", "已获得的 flag 作为成果保留")

    def test_reopen_leaves_audit_event(self) -> None:
        mission = _terminal_mission()
        mission.reopen("续跑")
        reopened = [e for e in mission.events if e.action == "mission_reopened"]
        self.assertEqual(len(reopened), 1)
        self.assertEqual(reopened[0].details.get("previous"), "completed")
        self.assertEqual(reopened[0].details.get("current"), "analysis")

    def test_reopen_incident_response_mission_returns_to_ir_track(self) -> None:
        mission = MissionState(
            target="evidence.E01", goal="应急研判", authorized=True,
            mission_mode="incident_response",
        )
        mission.transition(Phase.IR_IDENTIFICATION, "ir")
        mission.transition(Phase.IR_CONTAINMENT, "contain")
        mission.transition(Phase.COMPLETED, "done")

        self.assertTrue(mission.reopen("追问后续处置"))
        self.assertEqual(mission.phase, Phase.IR_IDENTIFICATION)

    def test_reopen_is_noop_for_running_mission(self) -> None:
        mission = MissionState(target="10.0.0.5", goal="探测", authorized=True)
        mission.transition(Phase.RECON, "recon")

        self.assertFalse(mission.reopen("不该生效"))
        self.assertEqual(mission.phase, Phase.RECON)

    def test_terminal_transition_table_still_blocks_reentry(self) -> None:
        """普通 transition() 仍不允许从终态回到工作阶段——只有 reopen 是例外。"""
        mission = _terminal_mission()
        with self.assertRaises(ValueError):
            mission.transition(Phase.ANALYSIS, "偷偷复活")


class ContinuationContractTest(unittest.TestCase):
    def test_run_mission_accepts_continuation_flag(self) -> None:
        import main

        params = inspect.signature(main.run_mission).parameters
        self.assertIn("continuation", params)
        self.assertFalse(params["continuation"].default)

    def test_api_run_and_cleanup_forwards_continuation(self) -> None:
        import api

        params = inspect.signature(api._run_and_cleanup).parameters
        self.assertIn("continuation", params)

    def test_continuation_route_exists(self) -> None:
        import api

        self.assertTrue(callable(api._start_continuation_run))


if __name__ == "__main__":
    unittest.main()
