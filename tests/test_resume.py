"""run_mission resume 语义测试（阶段 2 API 闸门部分）。

覆盖计划恢复规则：
- 终态任务不重复执行（直接返回，不创建模型/不进入主循环）。
- uncertain 存在不确定动作时禁止自动重放（抛 RuntimeError）。
- 无状态文件时拒绝恢复。
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.TaskState import MissionState, MissionStore, Phase
from core.session_runner import MissionRuntime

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


if __name__ == "__main__":
    unittest.main()
