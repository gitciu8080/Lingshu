"""M0 修复批回归：派工互斥、共享锁、报告证据化、上下文重置、提示词契约。

这些用例对应 2026-11-28 架构复盘查出的六个缺陷——它们都不影响"正常路径"，
所以既有 691 个用例全绿也照样存在，必须单独钉住。
"""
from __future__ import annotations

import asyncio
import re
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from core.TaskState import MissionState, MissionStore, Phase
from Tools.tooling import LazyAgent, reset_expert_context


def _mission() -> MissionState:
    mission = MissionState(target="challenge.zip", goal="获取 Flag", authorized=True)
    mission.transition(Phase.RECON, "fast 分支推进")
    mission.transition(Phase.ANALYSIS, "fast 分支执行")
    return mission


def _chunk_text(chunk) -> str:
    content = getattr(chunk, "content", chunk)
    if isinstance(content, str):
        return content
    return "".join(getattr(block, "text", str(block)) for block in content)


def _fake_expert(name: str) -> SimpleNamespace:
    expert = SimpleNamespace(name=name)
    return SimpleNamespace(name=name, get=AsyncMock(return_value=expert))


class _CaptainFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = MissionStore(Path(self.temp.name) / "mission.json")
        self.mission = _mission()
        self.experts = {
            "attack": _fake_expert("Mike - 网络渗透专家"),
            "reverse": _fake_expert("Ryan - 逆向程序专家"),
            "triage": _fake_expert("Iris - 文件分析专家"),
            "recon": _fake_expert("Ethan - 网络侦察专家"),
            "analysis": _fake_expert("Nora - 漏洞研判专家"),
        }

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _build(self, **kwargs):
        from agent.Captain import create_fast_captain_agent

        defaults = dict(
            model=SimpleNamespace(),
            experts=self.experts,
            mission=self.mission,
            store=self.store,
            event_callback=None,
            target="127.0.0.1",
            workdir=self.temp.name,
            timeout=5,
            max_iters=15,
        )
        defaults.update(kwargs)
        return create_fast_captain_agent(**defaults)


class SharedInstanceMutexTest(_CaptainFixture):
    """triage 与 recon 可能指向同一个 LazyAgent（只装配单一侦察能力时）。"""

    def test_same_instance_is_mutually_exclusive_across_roles(self) -> None:
        shared = _fake_expert("Iris - 文件分析专家")
        experts = dict(self.experts)
        experts["triage"] = shared
        experts["recon"] = shared
        captain = self._build(experts=experts)
        spawn = asyncio.run(captain.toolkit.get_tool("spawn_expert"))

        async def scenario() -> tuple[str, str]:
            gate = asyncio.Event()

            async def slow(*_args, **_kwargs):
                await gate.wait()
                return "报告"

            with patch(
                "agent.Captain.run_expert_reply_with_continuation", new=slow,
            ):
                first = await spawn.call(role="triage", objective="体检附件", background=True)
                second = await spawn.call(role="recon", objective="扫端口", background=True)
                gate.set()
                pending = list(captain._lingshu_bg["running"].values())
                await asyncio.sleep(0)
                for entry in pending:
                    await entry["task"]
            return _chunk_text(first), _chunk_text(second)

        first, second = asyncio.run(scenario())
        self.assertIn("后台执行", first)
        self.assertIn("同一个 Agent 实例", second)

    def test_distinct_instances_still_parallel(self) -> None:
        captain = self._build()
        spawn = asyncio.run(captain.toolkit.get_tool("spawn_expert"))

        async def scenario() -> tuple[str, str]:
            gate = asyncio.Event()

            async def slow(*_args, **_kwargs):
                await gate.wait()
                return "报告"

            with patch(
                "agent.Captain.run_expert_reply_with_continuation", new=slow,
            ):
                first = await spawn.call(role="triage", objective="体检附件", background=True)
                second = await spawn.call(role="recon", objective="扫端口", background=True)
                gate.set()
                pending = list(captain._lingshu_bg["running"].values())
                await asyncio.sleep(0)
                for entry in pending:
                    await entry["task"]
            return _chunk_text(first), _chunk_text(second)

        first, second = asyncio.run(scenario())
        self.assertIn("后台执行", first)
        self.assertIn("后台执行", second)


class SharedRoleLockTest(_CaptainFixture):
    def test_analysis_lock_blocks_until_released(self) -> None:
        from agent.Captain import create_fast_captain_agent

        lock = asyncio.Lock()
        captain = create_fast_captain_agent(
            model=SimpleNamespace(),
            experts=self.experts,
            mission=self.mission,
            store=self.store,
            event_callback=None,
            target="127.0.0.1",
            workdir=self.temp.name,
            timeout=5,
            max_iters=15,
            role_locks={"analysis": lock},
        )
        spawn = asyncio.run(captain.toolkit.get_tool("spawn_expert"))

        async def scenario() -> bool:
            async def quick(*_args, **_kwargs):
                return "研判完成"

            await lock.acquire()          # 模拟 Attack/Reserve 内部调用持锁
            try:
                with patch(
                    "agent.Captain.run_expert_reply_with_continuation", new=quick,
                ):
                    task = asyncio.create_task(
                        spawn.call(role="analysis", objective="研判 CVE"),
                    )
                    await asyncio.sleep(0.05)
                    blocked = not task.done()
                return blocked
            finally:
                lock.release()
                await asyncio.sleep(0)

        self.assertTrue(asyncio.run(scenario()), "共享分析锁被占用时不应完成")
        self.assertFalse(lock.locked())


class ReportEvidenceTest(_CaptainFixture):
    def test_report_registers_evidence_and_finding(self) -> None:
        captain = self._build()
        spawn = asyncio.run(captain.toolkit.get_tool("spawn_expert"))
        with patch(
            "agent.Captain.run_expert_reply_with_continuation",
            new=AsyncMock(return_value="http://10.0.0.5:8080/admin [200] [登录页] [nginx 1.24]"),
        ):
            asyncio.run(spawn.call(role="recon", objective="扫 10.0.0.5"))

        sources = [record.source for record in self.mission.evidence_records]
        self.assertIn("fast:recon", sources, "fast 报告必须落证据")
        self.assertTrue(self.mission.findings, "fast 报告必须进 findings 时间线")
        self.assertTrue(
            any(asset["host"] == "10.0.0.5" for asset in
                [a.__dict__ if hasattr(a, "__dict__") else a for a in self.mission.assets]),
            "侦察报告中的资产应确定性入台账",
        )
        self.assertGreaterEqual(self.mission.checkpoint_seq, 1, "报告后应写检查点")


class ResetExpertContextTest(unittest.TestCase):
    def test_unmaterialized_lazy_agent_reports_success(self) -> None:
        lazy = LazyAgent("Iris", lambda: SimpleNamespace())
        self.assertTrue(reset_expert_context(lazy))

    def test_materialized_lazy_agent_context_is_cleared(self) -> None:
        state = SimpleNamespace(summary="旧摘要", context=[{"role": "user"}])
        inner = SimpleNamespace(state=state)
        lazy = LazyAgent("Iris", lambda: inner)
        # 直接置位已物化缓存：简化桩不是 Agent，走 get() 会被类型校验拒绝。
        lazy._agent = inner

        self.assertTrue(reset_expert_context(lazy))
        self.assertEqual(state.summary, "")
        self.assertEqual(state.context, [])


class PromptContractTest(unittest.TestCase):
    """提示词里写的工具名必须与注册名一致——此前模型照提示词调用会撞空。"""

    def setUp(self) -> None:
        path = Path(__file__).resolve().parent.parent / "agent" / "Prompt" / "FAST_CAPTAIN.md"
        self.prompt = path.read_text(encoding="utf-8")

    def test_uses_registered_completion_tool_name(self) -> None:
        self.assertIn("fast_complete_mission", self.prompt)
        self.assertIsNone(
            re.search(r"(?<!fast_)complete_mission", self.prompt),
            "提示词不能出现未注册的 complete_mission",
        )

    def test_uses_registered_flag_submit_tool_name(self) -> None:
        self.assertIn("`submit_flag`", self.prompt)
        self.assertIsNone(
            re.search(r"(?<!_)submit_nss_flag", self.prompt),
            "提示词不能出现未注册的 submit_nss_flag",
        )

    def test_no_blanket_one_expert_per_turn_rule(self) -> None:
        self.assertNotIn("每轮最多派一位专家；专家报告未回来前不做其他派工", self.prompt)


if __name__ == "__main__":
    unittest.main()
