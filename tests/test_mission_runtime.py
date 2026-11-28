"""MissionRuntime：常驻容器的不变量与回收判据。

容器本身不做事，所以测试只钉两件容易写错的东西：
- 回收判据只依赖单调时钟（wall clock 被改不会导致误判）；
- summary 不泄露对象地址，且能反映"谁已物化"。
"""
from __future__ import annotations

import copy
import unittest

from core.TaskState import MissionState
from core.session_runner import (
    DEFAULT_IDLE_TTL_SECONDS,
    MissionRuntime,
    runtime_matches_disk,
    verify_bindings,
)


class _Mission:
    def __init__(self) -> None:
        self.phase = "analysis"


class _Lazy:
    def __init__(self, loaded: bool) -> None:
        self.loaded = loaded


class MissionRuntimeTest(unittest.TestCase):
    def _runtime(self, **kwargs) -> MissionRuntime:
        return MissionRuntime(mission=_Mission(), store=object(), **kwargs)

    def test_touch_counts_turns_and_refreshes_idle(self) -> None:
        runtime = self._runtime()
        runtime.last_turn_at = 0.0
        runtime.touch()
        self.assertEqual(runtime.turns, 1)
        self.assertLess(runtime.idle_seconds(), 1.0)

    def test_recycle_uses_monotonic_clock(self) -> None:
        runtime = self._runtime()
        self.assertFalse(runtime.should_recycle(60, now=runtime.last_turn_at + 1))
        self.assertTrue(
            runtime.should_recycle(60, now=runtime.last_turn_at + DEFAULT_IDLE_TTL_SECONDS),
        )

    def test_negative_idle_is_clamped(self) -> None:
        runtime = self._runtime()
        runtime.last_turn_at = 100.0
        self.assertEqual(runtime.idle_seconds(now=50.0), 0.0)

    def test_summary_reports_modes_and_loaded_experts(self) -> None:
        runtime = self._runtime(
            run_mode="fast",
            mission_mode="incident_response",
            experts={"hunt": _Lazy(True), "detect": _Lazy(False)},
            models={"orchestrator": object(), "recon": object()},
        )
        summary = runtime.summary()
        self.assertEqual(summary["run_mode"], "fast")
        self.assertEqual(summary["mission_mode"], "incident_response")
        self.assertEqual(summary["experts_loaded"], ["hunt"])
        self.assertEqual(summary["models"], ["orchestrator", "recon"])
        self.assertFalse(summary["approval_pending"])
        # 摘要里只出现名字，不出现对象 repr
        self.assertNotIn("object at 0x", str(summary))


class RuntimeMatchesDiskTest(unittest.TestCase):
    """复用 runtime 的前提：内存 mission 与磁盘快照逐字段一致。

    不一致就意味着外部进程改过权威状态；此时复用旧实例会在下一次 save 里
    把外部变更静默覆盖，所以判据必须走全量内容指纹而不是"事件条数"。
    """

    def _mission(self, session_id: str = "s-1") -> MissionState:
        return MissionState(
            target="10.0.0.5", goal="应急研判", authorized=True,
            session_id=session_id,
        )

    def _runtime(self, mission) -> MissionRuntime:
        return MissionRuntime(mission=mission, store=object())

    def test_identical_state_matches(self) -> None:
        mission = self._mission()
        self.assertTrue(runtime_matches_disk(self._runtime(mission), mission))

    def test_equivalent_copy_matches(self) -> None:
        mission = self._mission()
        self.assertTrue(
            runtime_matches_disk(self._runtime(mission), copy.deepcopy(mission)),
        )

    def test_unsaved_memory_change_breaks_match(self) -> None:
        mission = self._mission()
        disk_snapshot = copy.deepcopy(mission)  # 磁盘侧：变更前的快照
        runtime = self._runtime(mission)
        mission.record("system", "unsaved_change")
        self.assertFalse(runtime_matches_disk(runtime, disk_snapshot))

    def test_different_session_never_matches(self) -> None:
        mission = self._mission("s-1")
        self.assertFalse(
            runtime_matches_disk(self._runtime(mission), self._mission("s-2")),
        )

    def test_missing_side_returns_false(self) -> None:
        self.assertFalse(runtime_matches_disk(self._runtime(None), self._mission()))
        self.assertFalse(runtime_matches_disk(self._runtime(self._mission()), None))


class EmitProxyTest(unittest.TestCase):
    """emit 是常驻对象与"当前订阅"之间唯一的间接层。"""

    def setUp(self) -> None:
        self.runtime = MissionRuntime(mission=_Mission(), store=object())

    def test_emit_without_callback_is_noop(self) -> None:
        self.runtime.emit("phase_change", phase="analysis")  # 不抛即可

    def test_emit_forwards_and_follows_rebinding(self) -> None:
        seen: list[tuple[str, dict]] = []
        self.runtime.event_callback = lambda event, **fields: seen.append((event, fields))
        self.runtime.emit("first", a=1)
        # 换回合重绑后，同一个 emit 代理（常驻对象持有的引用）必须落到新出口。
        self.runtime.event_callback = lambda event, **fields: seen.append((f"new:{event}", fields))
        self.runtime.emit("second", b=2)
        self.assertEqual(
            seen,
            [("first", {"a": 1}), ("new:second", {"b": 2})],
        )


class VerifyBindingsTest(unittest.TestCase):
    """迁移护栏：runtime 字段必须与局部变量指向同一对象。"""

    def setUp(self) -> None:
        self.mission = _Mission()
        self.store = object()
        self.runtime = MissionRuntime(mission=self.mission, store=self.store)

    def test_same_object_reports_true(self) -> None:
        report = verify_bindings(
            self.runtime, mission=self.mission, store=self.store,
        )
        self.assertEqual(report, {"mission": True, "store": True})

    def test_forked_object_reports_false(self) -> None:
        other = object()
        report = verify_bindings(self.runtime, store=other)
        self.assertEqual(report, {"store": False})

    def test_missing_field_reports_false(self) -> None:
        report = verify_bindings(self.runtime, not_a_field=object())
        self.assertEqual(report, {"not_a_field": False})

    def test_none_field_compared_by_identity(self) -> None:
        # workspace 未挂载时为 None：传 None 应判一致，传对象应判分叉
        self.assertTrue(verify_bindings(self.runtime, workspace=None)["workspace"])
        self.assertFalse(verify_bindings(self.runtime, workspace=object())["workspace"])


if __name__ == "__main__":
    unittest.main()
