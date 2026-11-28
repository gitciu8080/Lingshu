"""SessionRunner：回合生命周期与回收判据。

这些用例钉的是接线时最容易踩的四处：
- 并发开回合（上回合未结束）必须拒绝，否则两个 run_mission 会踩同一份状态；
- 空闲计时从回合**结束**时刻起算，不是开始；
- 有子任务或挂起审批时不得回收（会丢上下文）；
- 回收后不得再开回合——新消息必须按快照重建 runtime。
"""
from __future__ import annotations

import unittest
from types import SimpleNamespace

from core.session_runner import (
    ACTIVE,
    CLOSED,
    END_POLICY_AUTO,
    END_POLICY_MANUAL,
    IDLE,
    MissionRuntime,
    RunnerBusyError,
    SessionRunner,
)


class _Mission:
    phase = "analysis"


def _runner(ttl: float = 1800.0, **runtime_kwargs) -> SessionRunner:
    runtime = MissionRuntime(mission=_Mission(), store=object(), **runtime_kwargs)
    return SessionRunner(runtime=runtime, idle_ttl_seconds=ttl)


class TurnLifecycleTest(unittest.TestCase):
    def test_begin_counts_turn_and_activates(self) -> None:
        runner = _runner()
        self.assertEqual(runner.begin_turn(), 1)
        self.assertEqual(runner.status, ACTIVE)
        self.assertEqual(runner.runtime.turns, 1)

    def test_double_begin_rejected(self) -> None:
        runner = _runner()
        runner.begin_turn()
        with self.assertRaises(RuntimeError):
            runner.begin_turn()

    def test_end_without_turn_rejected(self) -> None:
        with self.assertRaises(RuntimeError):
            _runner().end_turn()

    def test_idle_clock_starts_at_turn_end(self) -> None:
        runner = _runner()
        runner.begin_turn()
        runner.end_turn(now=1000.0)
        # 空闲从结束时刻算：结束瞬间 idle=0，100s 后正好 100s。
        self.assertEqual(runner.runtime.idle_seconds(now=1000.0), 0.0)
        self.assertEqual(runner.runtime.idle_seconds(now=1100.0), 100.0)

    def test_closed_runner_rejects_new_turn(self) -> None:
        runner = _runner()
        runner.begin_turn()
        runner.end_turn()
        runner.recycle()
        self.assertEqual(runner.status, CLOSED)
        with self.assertRaises(RuntimeError):
            runner.begin_turn()


class RecycleJudgementTest(unittest.TestCase):
    def test_active_never_recycles(self) -> None:
        runner = _runner(ttl=1)
        runner.begin_turn()
        far = runner.runtime.last_turn_at + 10_000
        self.assertFalse(runner.should_recycle(far))

    def test_idle_past_ttl_recycles(self) -> None:
        runner = _runner(ttl=60)
        runner.begin_turn()
        runner.end_turn(now=1000.0)
        self.assertFalse(runner.should_recycle(now=1030.0))
        self.assertTrue(runner.should_recycle(now=1060.0))

    def test_running_task_blocks_recycle(self) -> None:
        runner = _runner(ttl=60)
        runner.begin_turn()
        runner.end_turn(now=1000.0)
        runner.runtime.agent_tasks.add(object())
        self.assertFalse(runner.should_recycle(now=99_999.0))
        with self.assertRaises(RunnerBusyError):
            runner.recycle(now=99_999.0)

    def test_pending_approval_blocks_recycle(self) -> None:
        runner = _runner(ttl=60)
        runner.runtime.approval_broker = SimpleNamespace(waiting=True)
        runner.begin_turn()
        runner.end_turn(now=1000.0)
        self.assertFalse(runner.should_recycle(now=99_999.0))

    def test_recycle_from_active_rejected(self) -> None:
        runner = _runner()
        runner.begin_turn()
        with self.assertRaises(RunnerBusyError):
            runner.recycle()

    def test_recycle_plan_shape(self) -> None:
        runner = _runner(ttl=60, run_mode="fast")
        runner.begin_turn()
        runner.end_turn(now=1000.0)
        plan = runner.recycle(now=1100.0)
        self.assertEqual(plan["reason"], "idle_ttl")
        self.assertEqual(plan["snapshot_roles"], ["captain"])
        self.assertIn("workspace", plan["release"])


class ProjectionTest(unittest.TestCase):
    def test_projection_only_has_active_and_idle(self) -> None:
        runner = _runner()
        self.assertEqual(runner.projection_status(), IDLE)
        runner.begin_turn()
        self.assertEqual(runner.projection_status(), ACTIVE)
        runner.end_turn()
        runner.recycle()
        self.assertEqual(runner.projection_status(), IDLE)

    def test_end_policy_controls_session_termination(self) -> None:
        auto = _runner()
        manual = _runner()
        manual.end_policy = END_POLICY_MANUAL
        self.assertEqual(auto.end_policy, END_POLICY_AUTO)
        self.assertTrue(auto.mission_terminal_ends_session())
        self.assertFalse(manual.mission_terminal_ends_session())

    def test_summary_exposes_state_without_object_repr(self) -> None:
        runner = _runner(run_mode="standard")
        runner.begin_turn()
        summary = runner.summary()
        self.assertEqual(summary["status"], ACTIVE)
        self.assertEqual(summary["end_policy"], END_POLICY_AUTO)
        self.assertTrue(summary["busy"] is False)
        self.assertNotIn("object at 0x", str(summary))


if __name__ == "__main__":
    unittest.main()
