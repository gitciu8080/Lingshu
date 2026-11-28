"""标准模式的辅助专家派工：按需注册、未知角色可读拒绝。

hunt/detect 原本只挂在快速模式，标准模式（Orchestrator）派不到——IR 跑标准
模式时这两个专家等于摆设。这里验证 extra_experts 的接线与拒绝话术。
"""
from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from agent.Orchestrator import create_orchestrator_agent
from core.TaskState import MissionState, MissionStore, Phase


def _mission() -> MissionState:
    mission = MissionState(target="10.0.0.5", goal="应急研判", authorized=True)
    mission.transition(Phase.RECON, "recon")
    mission.transition(Phase.ANALYSIS, "analysis")
    return mission


def _tool_names(agent) -> set[str]:
    schemas = asyncio.run(agent.toolkit.get_tool_schemas())
    if isinstance(schemas, dict) and "tools" in schemas:
        return {item["function"]["name"] for item in schemas["tools"]}
    return {item["function"]["name"] for item in schemas}


class AuxExpertDispatchTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = MissionStore(Path(self.temp.name) / "mission.json")
        self.mission = _mission()
        self.stub = SimpleNamespace(name="Hunt - 威胁狩猎分析师")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _build(self, **kwargs):
        defaults = dict(
            model=SimpleNamespace(),
            recon_agent=SimpleNamespace(name="Ethan"),
            attack_agent=SimpleNamespace(name="Mike"),
            reserve_agent=SimpleNamespace(name="Ryan"),
            mission=self.mission,
            store=self.store,
            event_callback=None,
            max_iters=5,
        )
        defaults.update(kwargs)
        return create_orchestrator_agent(**defaults)

    def test_tool_registered_only_when_experts_provided(self) -> None:
        plain = self._build()
        self.assertNotIn("dispatch_expert", _tool_names(plain))

        with_experts = self._build(extra_experts={"hunt": self.stub, "detect": self.stub})
        self.assertIn("dispatch_expert", _tool_names(with_experts))

    def test_unknown_role_returns_available_list(self) -> None:
        agent = self._build(extra_experts={"hunt": self.stub})
        tool = asyncio.run(agent.toolkit.get_tool("dispatch_expert"))
        result = asyncio.run(tool.call(role="nope", objective="看看日志"))
        text = "".join(getattr(block, "text", str(block)) for block in result.content)
        self.assertIn("未启用", text)
        self.assertIn("hunt", text)

    def test_unified_dispatch_task_registered_always(self) -> None:
        """dispatch_task 是统一入口，不依赖 extra_experts 是否存在。"""
        self.assertIn("dispatch_task", _tool_names(self._build()))

    def test_reverse_without_binary_path_rejected(self) -> None:
        agent = self._build()
        tool = asyncio.run(agent.toolkit.get_tool("dispatch_task"))
        result = asyncio.run(tool.call(role="reverse", objective="分析算法"))
        text = "".join(getattr(block, "text", str(block)) for block in result.content)
        self.assertIn("binary_path", text)

    def test_unknown_role_through_unified_entry(self) -> None:
        agent = self._build()
        tool = asyncio.run(agent.toolkit.get_tool("dispatch_task"))
        result = asyncio.run(tool.call(role="nope", objective="x"))
        text = "".join(getattr(block, "text", str(block)) for block in result.content)
        self.assertIn("未知角色", text)

    def test_empty_objective_rejected(self) -> None:
        agent = self._build(extra_experts={"hunt": self.stub})
        tool = asyncio.run(agent.toolkit.get_tool("dispatch_expert"))
        result = asyncio.run(tool.call(role="hunt", objective="  "))
        text = "".join(getattr(block, "text", str(block)) for block in result.content)
        self.assertIn("objective", text)


if __name__ == "__main__":
    unittest.main()
