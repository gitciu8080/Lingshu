"""会话生命周期与常驻容器（合并自 7 个历史测试文件）。

本文件由分批测试整合生成：各组用例保持原样，仅合并 import 与顶层命名，
重名符号以 `<来源模块>__<原名>` 前缀区分。
"""
from __future__ import annotations

from core.TaskState import MissionState
from core.TaskState import MissionState, MissionStore, Phase
from core.resident import ResidentRegistry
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
from core.session_runner import (
    DEFAULT_IDLE_TTL_SECONDS,
    MissionRuntime,
    runtime_matches_disk,
    verify_bindings,
)
from core.session_runner import MissionRuntime
from core.session_runner import MissionRuntime, SessionRunner
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from unittest.mock import patch
import api
import asyncio
import copy
import core.auth as auth
import core.session_store as session_store
import inspect
import tempfile
import unittest


# ── 来源: test_mission_runtime.py — MissionRuntime：常驻容器的不变量与回收判据。 ──
#    
#    容器本身不做事，所以测试只钉两件容易写错的东西：
#    - 回收判据只依赖单调时钟（wall clock 被改不会导致误判）；
#    - summary 不泄露对象地址，且能反映"谁已物化"。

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


# ── 来源: test_resident.py — ResidentRegistry：条目生命周期与回收清单。 ──
#    
#    判据不在注册表里重算——用例只验证"透传 SessionRunner.should_recycle"和
#    "取出即移除"这两件事；TTL/忙闲的细节由 test_session_runner 守。

class _test_resident__Mission:
    phase = "analysis"

def _runner(ttl: float = 1800.0) -> SessionRunner:
    runtime = MissionRuntime(mission=_test_resident__Mission(), store=object())
    return SessionRunner(runtime=runtime, idle_ttl_seconds=ttl)

class ResidentRegistryTest(unittest.TestCase):
    def test_put_get_pop(self) -> None:
        registry = ResidentRegistry()
        runner = _runner()
        registry.put("s1", runner, user_id=7)
        self.assertIs(registry.get("s1").runner, runner)
        self.assertEqual(registry.get("s1").user_id, 7)
        self.assertIs(registry.pop("s1").runner, runner)
        self.assertIsNone(registry.get("s1"))
        self.assertIsNone(registry.pop("s1"))

    def test_sweep_only_returns_expired(self) -> None:
        registry = ResidentRegistry()
        expired = _runner(ttl=60)
        expired.begin_turn()
        expired.end_turn(now=1000.0)
        active = _runner(ttl=60)
        active.begin_turn()

        registry.put("expired", expired)
        registry.put("active", active)
        swept = registry.sweep(now=1100.0)

        self.assertEqual([entry.session_id for entry in swept], ["expired"])
        self.assertEqual(len(registry), 1)
        self.assertIs(registry.get("active").runner, active)

    def test_busy_runner_is_not_swept(self) -> None:
        registry = ResidentRegistry()
        busy = _runner(ttl=60)
        busy.begin_turn()
        busy.end_turn(now=1000.0)
        busy.runtime.agent_tasks.add(object())
        registry.put("busy", busy)

        self.assertEqual(registry.sweep(now=99_999.0), [])
        self.assertEqual(len(registry), 1)

    def test_sweep_is_destructive(self) -> None:
        registry = ResidentRegistry()
        runner = _runner(ttl=60)
        runner.begin_turn()
        runner.end_turn(now=1000.0)
        registry.put("s1", runner)

        self.assertEqual(len(registry.sweep(now=2000.0)), 1)
        self.assertEqual(registry.sweep(now=2000.0), [], "取出后不得再次回收")

    def test_clear_returns_everything(self) -> None:
        registry = ResidentRegistry()
        registry.put("a", _runner())
        registry.put("b", _runner())
        cleared = registry.clear()
        self.assertEqual(sorted(entry.session_id for entry in cleared), ["a", "b"])
        self.assertEqual(len(registry), 0)

    def test_trim_evicts_oldest_idle_and_skips_busy(self) -> None:
        registry = ResidentRegistry()
        for index in range(3):
            runner = _runner()
            runner.begin_turn()
            runner.end_turn(now=1000.0 + index)
            registry.put(f"s{index}", runner)
        busy = _runner()
        busy.begin_turn()
        busy.end_turn(now=900.0)  # 最旧，但忙：不得淘汰
        busy.runtime.agent_tasks.add(object())
        registry.put("busy", busy)

        evicted = registry.trim(2)

        self.assertEqual([entry.session_id for entry in evicted], ["s0", "s1"])
        self.assertEqual(len(registry), 2)
        self.assertIsNotNone(registry.get("busy"))

    def test_summary_reports_idle_without_object_repr(self) -> None:
        registry = ResidentRegistry()
        registry.put("s1", _runner())
        summary = registry.summary()
        self.assertEqual(summary["size"], 1)
        self.assertEqual(summary["sessions"], ["s1"])
        self.assertIn("s1", summary["idle_seconds"])
        self.assertNotIn("object at 0x", str(summary))

class ReleaseRuntimeTest(unittest.IsolatedAsyncioTestCase):
    """回收最后一步：关 MCP 会话并清空引用（防止误用已关闭句柄）。"""

    async def test_release_closes_experts_and_clears_refs(self) -> None:
        from main import release_mission_runtime

        attack = SimpleNamespace(name="attack")
        reserve = SimpleNamespace(name="reserve")
        runtime = MissionRuntime(
            mission=_test_resident__Mission(),
            store=object(),
            experts={"attack": attack, "reserve": reserve, "hunt": SimpleNamespace()},
            models={"primary": object()},
            workspace=object(),
        )
        with patch("main.close_attack_agent", new=AsyncMock()) as close_attack, patch(
            "main.close_reverse_agent", new=AsyncMock(),
        ) as close_reverse:
            await release_mission_runtime(runtime)

        close_attack.assert_awaited_once_with(attack)
        close_reverse.assert_awaited_once_with(reserve)
        self.assertEqual(runtime.experts, {})
        self.assertEqual(runtime.models, {})
        self.assertIsNone(runtime.workspace)

class ApiResidentWiringTest(unittest.IsolatedAsyncioTestCase):
    """api 侧接线：回合结束把容器收回表、异常/删除时释放。"""

    def setUp(self) -> None:
        import api

        self.api = api
        self._saved_registry = api._resident
        api._resident = ResidentRegistry()
        self._flag = patch.object(api, "_RESIDENT_SESSIONS", True)
        self._flag.start()
        self.ctx = SimpleNamespace(user_id=7)

    def tearDown(self) -> None:
        self._flag.stop()
        self.api._resident = self._saved_registry

    def _runtime(self) -> MissionRuntime:
        return MissionRuntime(mission=_test_resident__Mission(), store=object())

    async def test_first_turn_registers_idle_runner(self) -> None:
        runtime = self._runtime()
        runner = self.api._remember_resident(
            "s1", self.ctx, {"runtime": runtime}, None,
        )
        self.assertIsNotNone(runner)
        self.assertIs(self.api._resident.get("s1").runner, runner)
        self.assertEqual(runner.status, "idle")
        self.assertEqual(runner.runtime.turns, 1)

    async def test_early_return_puts_old_runner_back(self) -> None:
        runner = SessionRunner(runtime=self._runtime(), idle_ttl_seconds=60)
        runner.begin_turn()  # _run_and_cleanup 已开回合
        self.api._resident.put("s1", runner, user_id=7)

        out = self.api._remember_resident("s1", self.ctx, {}, runner)
        self.assertIs(out, runner)
        self.assertEqual(runner.status, "idle", "早返回不得把 runner 停在 active")
        self.assertIs(self.api._resident.get("s1").runner, runner)

    async def test_replaced_runtime_gets_new_runner(self) -> None:
        old_runtime = self._runtime()
        old_runner = SessionRunner(runtime=old_runtime, idle_ttl_seconds=60)
        old_runner.begin_turn()
        new_runtime = self._runtime()

        out = self.api._remember_resident(
            "s1", self.ctx, {"runtime": new_runtime}, old_runner,
        )
        self.assertIsNot(out, old_runner)
        self.assertIs(out.runtime, new_runtime)
        self.assertIs(self.api._resident.get("s1").runner, out)

    async def test_completed_turn_marks_idle_then_recycle_settles(self) -> None:
        """整条链路：回合成功 → 入表 + DB idle → TTL 回收 → DB 回终态。"""
        import asyncio
        import tempfile
        from pathlib import Path

        import core.auth as auth
        import core.session_store as session_store

        class _CompletedMission:
            phase = SimpleNamespace(value="completed")
            success = True

        with tempfile.TemporaryDirectory() as temp:
            db_patch = patch.object(
                auth, "DB_PATH", Path(temp) / "sessions.db",
            )
            db_patch.start()
            try:
                conn = auth.get_db()
                conn.execute(
                    "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL)"
                )
                conn.execute("INSERT INTO users (id, username) VALUES (1, 'tester')")
                conn.commit()
                conn.close()
                session_store.init_sessions_db()
                session_store.create_session(1, "10.0.0.1", session_id="sess-int")

                runtime = MissionRuntime(
                    mission=_CompletedMission(), store=object(),
                )

                async def fake_run_mission(**kwargs):
                    kwargs["runtime_sink"]["runtime"] = runtime
                    return SimpleNamespace(
                        phase=SimpleNamespace(value="completed"),
                        success=True, flag=None, summary="",
                    )

                ctx = self.api.SessionContext(
                    session_id="sess-int", user_id=1, input_queue=asyncio.Queue(),
                )
                with patch.object(self.api, "run_mission", new=fake_run_mission), patch.object(
                    self.api, "_save_long_term_memory", lambda *a, **k: None,
                ):
                    await self.api._run_and_cleanup(
                        "sess-int", ctx, "10.0.0.1", "g", "Min", "deepseek",
                        lambda *a, **k: None,
                    )

                self.assertEqual(
                    session_store.get_session("sess-int")["status"], "idle",
                    "容器保留后投影必须是 idle",
                )
                entry = self.api._resident.get("sess-int")
                self.assertIsNotNone(entry)
                self.assertIs(entry.runner.runtime, runtime)

                svc = SimpleNamespace(unpin=AsyncMock(), close_one=AsyncMock())
                with patch.object(
                    self.api, "get_workspace_service", return_value=svc,
                ), patch.object(
                    self.api, "release_mission_runtime", new=AsyncMock(),
                ):
                    await self.api._recycle_resident_entry(entry)

                self.assertEqual(
                    session_store.get_session("sess-int")["status"], "completed",
                    "容器回收后必须收敛回终态",
                )
                self.assertIsNone(self.api._resident.get("sess-int"))
            finally:
                self.api._terminal_contexts.pop("sess-int", None)
                db_patch.stop()

    async def test_release_pops_and_closes_workspace(self) -> None:
        runtime = self._runtime()
        self.api._resident.put(
            "s1", SessionRunner(runtime=runtime), user_id=7,
        )
        svc = SimpleNamespace(unpin=AsyncMock(), close_one=AsyncMock())

        with patch.object(
            self.api, "get_workspace_service", return_value=svc,
        ), patch.object(
            self.api, "release_mission_runtime", new=AsyncMock(),
        ) as release:
            await self.api._release_session_resources("s1", 7)

        release.assert_awaited_once_with(runtime)
        svc.unpin.assert_awaited_once_with(7, "s1")
        svc.close_one.assert_awaited_once_with(7, "s1")
        self.assertIsNone(self.api._resident.get("s1"))


# ── 来源: test_session_runner.py — SessionRunner：回合生命周期与回收判据。 ──
#    
#    这些用例钉的是接线时最容易踩的四处：
#    - 并发开回合（上回合未结束）必须拒绝，否则两个 run_mission 会踩同一份状态；
#    - 空闲计时从回合**结束**时刻起算，不是开始；
#    - 有子任务或挂起审批时不得回收（会丢上下文）；
#    - 回收后不得再开回合——新消息必须按快照重建 runtime。

class _test_session_runner__Mission:
    phase = "analysis"

def _test_session_runner__runner(ttl: float = 1800.0, **runtime_kwargs) -> SessionRunner:
    runtime = MissionRuntime(mission=_test_session_runner__Mission(), store=object(), **runtime_kwargs)
    return SessionRunner(runtime=runtime, idle_ttl_seconds=ttl)

class TurnLifecycleTest(unittest.TestCase):
    def test_begin_counts_turn_and_activates(self) -> None:
        runner = _test_session_runner__runner()
        self.assertEqual(runner.begin_turn(), 1)
        self.assertEqual(runner.status, ACTIVE)
        self.assertEqual(runner.runtime.turns, 1)

    def test_double_begin_rejected(self) -> None:
        runner = _test_session_runner__runner()
        runner.begin_turn()
        with self.assertRaises(RuntimeError):
            runner.begin_turn()

    def test_end_without_turn_rejected(self) -> None:
        with self.assertRaises(RuntimeError):
            _test_session_runner__runner().end_turn()

    def test_idle_clock_starts_at_turn_end(self) -> None:
        runner = _test_session_runner__runner()
        runner.begin_turn()
        runner.end_turn(now=1000.0)
        # 空闲从结束时刻算：结束瞬间 idle=0，100s 后正好 100s。
        self.assertEqual(runner.runtime.idle_seconds(now=1000.0), 0.0)
        self.assertEqual(runner.runtime.idle_seconds(now=1100.0), 100.0)

    def test_closed_runner_rejects_new_turn(self) -> None:
        runner = _test_session_runner__runner()
        runner.begin_turn()
        runner.end_turn()
        runner.recycle()
        self.assertEqual(runner.status, CLOSED)
        with self.assertRaises(RuntimeError):
            runner.begin_turn()

class RecycleJudgementTest(unittest.TestCase):
    def test_active_never_recycles(self) -> None:
        runner = _test_session_runner__runner(ttl=1)
        runner.begin_turn()
        far = runner.runtime.last_turn_at + 10_000
        self.assertFalse(runner.should_recycle(far))

    def test_idle_past_ttl_recycles(self) -> None:
        runner = _test_session_runner__runner(ttl=60)
        runner.begin_turn()
        runner.end_turn(now=1000.0)
        self.assertFalse(runner.should_recycle(now=1030.0))
        self.assertTrue(runner.should_recycle(now=1060.0))

    def test_running_task_blocks_recycle(self) -> None:
        runner = _test_session_runner__runner(ttl=60)
        runner.begin_turn()
        runner.end_turn(now=1000.0)
        runner.runtime.agent_tasks.add(object())
        self.assertFalse(runner.should_recycle(now=99_999.0))
        with self.assertRaises(RunnerBusyError):
            runner.recycle(now=99_999.0)

    def test_pending_approval_blocks_recycle(self) -> None:
        runner = _test_session_runner__runner(ttl=60)
        runner.runtime.approval_broker = SimpleNamespace(waiting=True)
        runner.begin_turn()
        runner.end_turn(now=1000.0)
        self.assertFalse(runner.should_recycle(now=99_999.0))

    def test_recycle_from_active_rejected(self) -> None:
        runner = _test_session_runner__runner()
        runner.begin_turn()
        with self.assertRaises(RunnerBusyError):
            runner.recycle()

    def test_recycle_plan_shape(self) -> None:
        runner = _test_session_runner__runner(ttl=60, run_mode="fast")
        runner.begin_turn()
        runner.end_turn(now=1000.0)
        plan = runner.recycle(now=1100.0)
        self.assertEqual(plan["reason"], "idle_ttl")
        self.assertEqual(plan["snapshot_roles"], ["captain"])
        self.assertIn("workspace", plan["release"])

class ProjectionTest(unittest.TestCase):
    def test_projection_only_has_active_and_idle(self) -> None:
        runner = _test_session_runner__runner()
        self.assertEqual(runner.projection_status(), IDLE)
        runner.begin_turn()
        self.assertEqual(runner.projection_status(), ACTIVE)
        runner.end_turn()
        runner.recycle()
        self.assertEqual(runner.projection_status(), IDLE)

    def test_end_policy_controls_session_termination(self) -> None:
        auto = _test_session_runner__runner()
        manual = _test_session_runner__runner()
        manual.end_policy = END_POLICY_MANUAL
        self.assertEqual(auto.end_policy, END_POLICY_AUTO)
        self.assertTrue(auto.mission_terminal_ends_session())
        self.assertFalse(manual.mission_terminal_ends_session())

    def test_summary_exposes_state_without_object_repr(self) -> None:
        runner = _test_session_runner__runner(run_mode="standard")
        runner.begin_turn()
        summary = runner.summary()
        self.assertEqual(summary["status"], ACTIVE)
        self.assertEqual(summary["end_policy"], END_POLICY_AUTO)
        self.assertTrue(summary["busy"] is False)
        self.assertNotIn("object at 0x", str(summary))


# ── 来源: test_idle_projection.py — idle 投影：任务终态但常驻容器存活时的 DB 运行态。 ──
#    
#    两条不变量：
#    - idle 必须能写入已完成的行（绕开终结性守卫），但普通 update 不能把终态
#      改写成 idle——那条守卫仍要挡住"正常流程把已完成任务改判"；
#    - idle 不是终态：进程重启后必须收敛回终态，否则保留策略永远不清理工作区。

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


# ── 来源: test_continuation.py — 对话式续跑（M1 v1）回归：终态重开与参数契约。 ──
#    
#    设计要点：终态迁移表故意禁止回到工作阶段，正常流程绝不能把已完成任务改判成
#    运行中；对话式续跑是受控例外，只能由 `MissionState.reopen` 打开并留审计事件。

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

class ReopenedProjectionTest(unittest.TestCase):
    """对话续跑必须同时重开 DB 投影——否则列表显示已完成、停止按钮点了被拒。"""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.db_patch = patch.object(
            auth, "DB_PATH", Path(self.temp.name) / "sessions.db",
        )
        self.db_patch.start()
        conn = auth.get_db()
        try:
            conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL)")
            conn.execute("INSERT INTO users (id, username) VALUES (1, 'tester')")
            conn.commit()
        finally:
            conn.close()
        session_store.init_sessions_db()
        session_store.create_session(1, "10.0.0.5", session_id="sess-cont")

    def tearDown(self) -> None:
        self.db_patch.stop()
        self.temp.cleanup()

    def test_reopen_clears_terminal_projection(self) -> None:
        session_store.update_session(
            "sess-cont", status="completed", phase="completed", success=True,
        )
        self.assertTrue(session_store.mark_session_reopened("sess-cont"))

        row = session_store.get_session("sess-cont")
        self.assertEqual(row["status"], "active")
        self.assertEqual(row["phase"], "analysis")
        self.assertIsNone(row["success"])
        # 非终态是取消接口的前置条件：终态会被直接拒绝"不能取消"
        self.assertNotIn(row["phase"], {"completed", "failed", "cancelled"})

    def test_incident_response_reopens_to_ir_track(self) -> None:
        session_store.update_session(
            "sess-cont", status="cancelled", phase="cancelled",
        )
        session_store.mark_session_reopened(
            "sess-cont", phase="ir_identification",
        )
        self.assertEqual(
            session_store.get_session("sess-cont")["phase"], "ir_identification",
        )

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

    def test_continuation_accepts_restored_agent_state(self) -> None:
        """续跑必须能把收尾保存的对话快照传进执行路径（任务记忆 + 对话记忆）。"""
        import api
        import main

        self.assertIn(
            "restored_agent_state",
            inspect.signature(main.run_mission).parameters,
        )
        self.assertIn(
            "restored_agent_state",
            inspect.signature(api._run_and_cleanup).parameters,
        )

    def test_continuation_route_exists(self) -> None:
        import api

        self.assertTrue(callable(api._start_continuation_run))


# ── 来源: test_resume.py — run_mission resume 语义测试（阶段 2 API 闸门部分）。 ──
#    
#    覆盖计划恢复规则：
#    - 终态任务不重复执行（直接返回，不创建模型/不进入主循环）。
#    - uncertain 存在不确定动作时禁止自动重放（抛 RuntimeError）。
#    - 无状态文件时拒绝恢复。

SESSION_ID = "resume-test-session"

def _store() -> MissionStore:
    base = Path(tempfile.mkdtemp(prefix="lingshu-resume-"))
    return MissionStore.for_session(SESSION_ID, base_dir=base)

class ResumeTerminalTest(unittest.IsolatedAsyncioTestCase):
    async def test_terminal_mission_is_returned_without_replay(self) -> None:
        store = _store()
        mission = MissionState(
            target="127.0.0.1:8080",
            goal="获取 Flag",
            authorized=True,
            session_id=SESSION_ID,
        )
        mission.transition(Phase.RECON, "开始")
        mission.transition(Phase.ANALYSIS, "分析")
        mission.transition(Phase.COMPLETED, "拿到 Flag")
        mission.success = True
        mission.flag = "flag{ok}"
        mission.resume_status = "terminal"
        store.save(mission)

        from main import run_mission

        # 终态恢复：不创建模型、不进入主循环 → 无需 API key
        with patch("main.Path") as _mock_path, patch(
            "main.MissionStore.for_session", return_value=store,
        ):
            result = await run_mission(
                target="127.0.0.1:8080",
                goal="获取 Flag",
                session_id=SESSION_ID,
                resume=True,
            )
        self.assertEqual(result.phase, Phase.COMPLETED)
        self.assertEqual(result.flag, "flag{ok}")

    async def test_cancelled_mission_is_terminal(self) -> None:
        store = _store()
        mission = MissionState(
            target="127.0.0.1", goal="g", authorized=True, session_id=SESSION_ID,
        )
        mission.transition(Phase.CANCELLED, "用户取消")
        mission.resume_status = "terminal"
        store.save(mission)

        from main import run_mission

        with patch("main.MissionStore.for_session", return_value=store):
            result = await run_mission(
                target="127.0.0.1", goal="g", session_id=SESSION_ID, resume=True,
            )
        self.assertEqual(result.phase, Phase.CANCELLED)

class ResumeUncertainTest(unittest.IsolatedAsyncioTestCase):
    async def test_uncertain_refuses_auto_replay(self) -> None:
        store = _store()
        mission = MissionState(
            target="127.0.0.1", goal="g", authorized=True, session_id=SESSION_ID,
        )
        mission.resume_status = "uncertain"
        mission.pending_action = {
            "tool": "scoped_shell",
            "args": {"command": "rm something"},
        }
        store.save(mission)

        from main import run_mission

        with patch("main.MissionStore.for_session", return_value=store):
            with self.assertRaises(RuntimeError) as ctx:
                await run_mission(
                    target="127.0.0.1", goal="g",
                    session_id=SESSION_ID, resume=True,
                )
        self.assertIn("不确定", str(ctx.exception))

    async def test_missing_state_refuses_resume(self) -> None:
        store = _store()  # 未 save 任何状态
        from main import run_mission

        with patch("main.MissionStore.for_session", return_value=store):
            with self.assertRaises(RuntimeError):
                await run_mission(
                    target="127.0.0.1", goal="g",
                    session_id=SESSION_ID, resume=True,
                )

class ResumeRunningTest(unittest.IsolatedAsyncioTestCase):
    async def test_running_status_is_promoted(self) -> None:
        """非终态恢复：resume 检查通过后会进入主循环（用 mock 模型创建
        抛错来证明已越过恢复闸门，且错误不是恢复检查类错误）。"""
        store = _store()
        mission = MissionState(
            target="127.0.0.1", goal="g", authorized=True, session_id=SESSION_ID,
        )
        mission.resume_status = "resumable"
        mission.checkpoint_seq = 3
        mission.workspace_id = "u1-resume-test-session"
        store.save(mission)

        from main import run_mission

        with patch("main.MissionStore.for_session", return_value=store), patch(
            "main.create_model", side_effect=RuntimeError("mock 模型不可用"),
        ), patch("main.get_rag_service") as mock_rag:
            mock_rag.return_value.middleware.return_value = None
            mock_rag.return_value.start = _noop_async
            try:
                await run_mission(
                    target="127.0.0.1", goal="g",
                    session_id=SESSION_ID, resume=True,
                )
                self.fail("mock 模型创建应抛错")
            except RuntimeError as exc:
                # 错误必须来自主循环的模型创建，而非恢复闸门
                self.assertEqual(str(exc), "mock 模型不可用")

class RuntimeReuseTest(unittest.IsolatedAsyncioTestCase):
    """常驻复用：只有 keep_runtime=True 且内存/磁盘一致时才复用同一实例。

    复用的收益是保住已物化的专家与工作区；代价是必须证明内存实例没有过期。
    这里用终态任务走 resume 早返回路径，不需要模型即可验证判定本身。
    """

    def _terminal(self, store: MissionStore) -> MissionState:
        mission = MissionState(
            target="127.0.0.1:8080",
            goal="获取 Flag",
            authorized=True,
            session_id=SESSION_ID,
        )
        mission.transition(Phase.RECON, "开始")
        mission.transition(Phase.ANALYSIS, "分析")
        mission.transition(Phase.COMPLETED, "拿到 Flag")
        mission.success = True
        mission.flag = "flag{ok}"
        mission.resume_status = "terminal"
        store.save(mission)
        return mission

    async def _resume(self, store: MissionStore, **kwargs):
        from main import run_mission

        with patch("main.MissionStore.for_session", return_value=store), patch("main.Path"):
            return await run_mission(
                target="127.0.0.1:8080",
                goal="获取 Flag",
                session_id=SESSION_ID,
                resume=True,
                **kwargs,
            )

    async def test_matching_runtime_reuses_same_mission_instance(self) -> None:
        store = _store()
        mission = self._terminal(store)
        runtime = MissionRuntime(mission=mission, store=store)

        result = await self._resume(
            store, keep_runtime=True, existing_runtime=runtime,
        )
        self.assertIs(result, mission, "一致时必须复用同一 MissionState 实例")

    async def test_diverged_runtime_falls_back_to_disk(self) -> None:
        store = _store()
        mission = self._terminal(store)
        runtime = MissionRuntime(mission=mission, store=store)
        mission.record("system", "unsaved_divergence")  # 内存领先磁盘（未落盘）

        result = await self._resume(
            store, keep_runtime=True, existing_runtime=runtime,
        )
        self.assertIsNot(result, mission, "分叉时必须以磁盘为准重建")
        self.assertEqual(result.phase, Phase.COMPLETED)
        self.assertEqual(result.flag, "flag{ok}")

    async def test_without_keep_runtime_existing_runtime_is_ignored(self) -> None:
        store = _store()
        mission = self._terminal(store)
        runtime = MissionRuntime(mission=mission, store=store)

        result = await self._resume(store, existing_runtime=runtime)
        self.assertIsNot(result, mission, "未开 keep_runtime 时维持历史一次性行为")

    async def test_nonterminal_reuse_publishes_same_runtime_to_sink(self) -> None:
        """非终态续跑：越过恢复闸门后 sink 里应是同一个容器（复用生效）。

        用 create_model 抛错截停在模型创建处——壳与挂载已经完成，足以验证
        复用判定接进了真实执行路径。
        """
        store = _store()
        mission = MissionState(
            target="127.0.0.1", goal="g", authorized=True, session_id=SESSION_ID,
        )
        mission.resume_status = "resumable"
        store.save(mission)
        runtime = MissionRuntime(mission=mission, store=store)
        sink: dict = {}

        await self._run_until_model_slot(
            store, runtime=runtime, sink=sink, keep_runtime=True,
        )
        self.assertIs(sink.get("runtime"), runtime)

    async def test_diverged_nonterminal_builds_fresh_runtime(self) -> None:
        store = _store()
        mission = MissionState(
            target="127.0.0.1", goal="g", authorized=True, session_id=SESSION_ID,
        )
        mission.resume_status = "resumable"
        store.save(mission)
        runtime = MissionRuntime(mission=mission, store=store)
        mission.record("system", "unsaved_divergence")  # 内存领先磁盘
        sink: dict = {}

        await self._run_until_model_slot(
            store, runtime=runtime, sink=sink, keep_runtime=True,
        )
        self.assertIsNot(sink.get("runtime"), runtime)
        self.assertIsNotNone(sink.get("runtime"))

    async def _run_until_model_slot(self, store, *, runtime, sink, keep_runtime):
        from main import run_mission

        with patch("main.MissionStore.for_session", return_value=store), patch(
            "main.create_model", side_effect=RuntimeError("mock 模型不可用"),
        ), patch("main.get_rag_service") as mock_rag:
            mock_rag.return_value.middleware.return_value = None
            mock_rag.return_value.start = _noop_async
            with self.assertRaises(RuntimeError) as ctx:
                await run_mission(
                    target="127.0.0.1", goal="g", session_id=SESSION_ID,
                    resume=True, keep_runtime=keep_runtime,
                    existing_runtime=runtime, runtime_sink=sink,
                )
        self.assertEqual(str(ctx.exception), "mock 模型不可用")

async def _noop_async() -> None:
    return None


# ── 来源: test_session_task_isolation.py — 会话任务协程结构性兜底与 mission_end payload 契约（2026-11-15 压测复盘）。 ──
#    
#    背景：畸形归档曾以 SystemExit 穿透 except Exception 杀死整个 uvicorn
#    进程（源头已改 RuntimeError，21317c0）；此处回归 _run_and_cleanup 的
#    结构性兜底——任务级 BaseException 永不升级为进程级死亡。
#    
#    同时锁定 mission_end 事件契约：payload 必须含 success/flag/phase，
#    workbench 驱动器（workbench_nss 等）据此直接判定成败，无需再
#    GET /api/session/{id} 轮询兜底。

def _ctx(cancel_requested: bool = False) -> SimpleNamespace:
    return SimpleNamespace(
        input_queue=asyncio.Queue(),
        agent_tasks=set(),
        steering_state={},
        cancel_requested=cancel_requested,
        tool_buffers={},
        user_id=1,
        task=None,
        pending_approval_request=None,
        approval_decision_submitted=False,
    )

def _completed_mission() -> SimpleNamespace:
    from core.TaskState import Phase

    return SimpleNamespace(
        success=True,
        phase=Phase.COMPLETED,
        flag="NSSCTF{ok}",
        summary="测试摘要",
    )

class SessionTaskIsolationTest(unittest.TestCase):
    """任务协程异常收敛：BaseException 不升级为进程级死亡。"""

    def _run(self, side_effect, ctx=None):
        events: list[tuple[str, dict]] = []
        callback = lambda etype, **payload: events.append((etype, payload))
        submitted: list[list[dict]] = []

        async def fake_submit(operations, **kwargs):
            submitted.append(list(operations))

        async def fake_flush():
            return None

        with patch.object(api, "run_mission", new=AsyncMock(side_effect=side_effect)), \
             patch.object(api, "session_store", new=SimpleNamespace(
                 get_session=lambda sid: {})), \
             patch.object(api.ps, "submit", new=fake_submit), \
             patch.object(api, "_flush_persistence", new=fake_flush), \
             patch.object(api, "_save_long_term_memory", new=lambda *a, **k: None):
            asyncio.run(api._run_and_cleanup(
                session_id="isolation-test-0001",
                ctx=ctx or _ctx(),
                target="10.10.10.5", goal="测试", model_ver="Min",
                provider="deepseek", callback=callback,
            ))
        return events, submitted

    def test_system_exit_converges_to_failed_session(self) -> None:
        # 2026-11-15 实测复现形态：任务协程内抛 SystemExit
        events, submitted = self._run(SystemExit(1))
        # 1) 异常被 _run_and_cleanup 捕获，协程正常返回（不 re-raise）
        error_events = [p for etype, p in events if etype == "error"]
        self.assertTrue(any("SystemExit" in str(p.get("message")) for p in error_events))
        # 2) mission_end 事件照常发出且 status=failed
        end_events = [p for etype, p in events if etype == "mission_end"]
        self.assertEqual(len(end_events), 1)
        self.assertEqual(end_events[0].get("status"), "failed")
        # 3) 会话落库操作含 status=failed（uvicorn 进程存活语义）
        fields = {}
        for ops in submitted:
            for op in ops:
                if op.get("type") == "session_update":
                    fields.update(op.get("fields") or {})
        self.assertEqual(fields.get("status"), "failed")
        self.assertEqual(fields.get("phase"), "failed")

    def test_runtime_error_converges_to_failed_session(self) -> None:
        events, submitted = self._run(RuntimeError("[安全错误] 解压失败: 路径冲突"))
        end_events = [p for etype, p in events if etype == "mission_end"]
        self.assertEqual(end_events[0].get("status"), "failed")
        self.assertTrue(any(
            "解压失败" in str(p.get("message")) for etype, p in events if etype == "error"
        ))

    def test_keyboard_interrupt_propagates(self) -> None:
        # KeyboardInterrupt 是运维停止服务的信号：保持向上传递
        with self.assertRaises(KeyboardInterrupt):
            self._run(KeyboardInterrupt())

class MissionEndPayloadTest(unittest.TestCase):
    """mission_end payload 必须透出 success/flag/phase。"""

    def _run(self, mission) -> list[tuple[str, dict]]:
        events: list[tuple[str, dict]] = []
        callback = lambda etype, **payload: events.append((etype, payload))

        async def fake_submit(operations, **kwargs):
            return None

        async def fake_flush():
            return None

        with patch.object(api, "run_mission", new=AsyncMock(return_value=mission)), \
             patch.object(api, "session_store", new=SimpleNamespace(
                 get_session=lambda sid: {})), \
             patch.object(api.ps, "submit", new=fake_submit), \
             patch.object(api, "_flush_persistence", new=fake_flush), \
             patch.object(api, "_save_long_term_memory", new=lambda *a, **k: None):
            asyncio.run(api._run_and_cleanup(
                session_id="payload-test-0001",
                ctx=_ctx(),
                target="10.10.10.5", goal="测试", model_ver="Min",
                provider="deepseek", callback=callback,
            ))
        return events

    def test_success_path_carries_success_flag_phase(self) -> None:
        events = self._run(_completed_mission())
        end_events = [p for etype, p in events if etype == "mission_end"]
        self.assertEqual(len(end_events), 1)
        payload = end_events[0]
        self.assertEqual(payload.get("status"), "completed")
        self.assertIs(payload.get("success"), True)
        self.assertEqual(payload.get("flag"), "NSSCTF{ok}")
        self.assertEqual(payload.get("phase"), "completed")

    def test_failed_path_carries_explicit_fields(self) -> None:
        from core.TaskState import Phase

        mission = SimpleNamespace(
            success=False, phase=Phase.FAILED, flag=None, summary="失败摘要",
        )
        events = self._run(mission)
        payload = [p for etype, p in events if etype == "mission_end"][0]
        self.assertEqual(payload.get("status"), "failed")
        self.assertIs(payload.get("success"), False)
        self.assertIsNone(payload.get("flag"))
        self.assertEqual(payload.get("phase"), "failed")

class MissionEndPersistenceTest(unittest.TestCase):
    """mission_end 落库映射与 SSE 回放重建均保留完整终态字段。"""

    def test_persistence_mapping_keeps_terminal_fields(self) -> None:
        from core.session_events import message_operation

        op = message_operation("s1", "mission_end", {
            "message": "任务执行已结束",
            "status": "completed",
            "success": True,
            "flag": "NSSCTF{ok}",
            "phase": "completed",
        })
        import json as _json

        content = _json.loads(op["content"])
        self.assertEqual(content["status"], "completed")
        self.assertIs(content["success"], True)
        self.assertEqual(content["flag"], "NSSCTF{ok}")
        self.assertEqual(content["phase"], "completed")

    def test_replay_rebuilds_terminal_fields(self) -> None:
        import json as _json

        stored = _json.dumps({
            "message": "任务已结束", "status": "failed",
            "success": False, "flag": None, "phase": "failed",
        }, ensure_ascii=False)
        event = api._message_to_event({
            "event_type": "mission_end", "session_id": "s1",
            "agent_name": "system", "seq": 9, "content": stored,
        })
        self.assertIs(event["success"], False)
        self.assertEqual(event["status"], "failed")
        self.assertEqual(event["phase"], "failed")

    def test_replay_tolerates_legacy_plain_text(self) -> None:
        # 旧版本落库的「状态: cancelled」纯文本：回放降级为 content，不抛错
        event = api._message_to_event({
            "event_type": "mission_end", "session_id": "s1",
            "agent_name": "system", "seq": 9, "content": "状态: cancelled",
        })
        self.assertEqual(event.get("content"), "状态: cancelled")
