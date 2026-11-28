"""ResidentRegistry：条目生命周期与回收清单。

判据不在注册表里重算——用例只验证"透传 SessionRunner.should_recycle"和
"取出即移除"这两件事；TTL/忙闲的细节由 test_session_runner 守。
"""
from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from core.resident import ResidentRegistry
from core.session_runner import MissionRuntime, SessionRunner


class _Mission:
    phase = "analysis"


def _runner(ttl: float = 1800.0) -> SessionRunner:
    runtime = MissionRuntime(mission=_Mission(), store=object())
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
            mission=_Mission(),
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
        return MissionRuntime(mission=_Mission(), store=object())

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


if __name__ == "__main__":
    unittest.main()
