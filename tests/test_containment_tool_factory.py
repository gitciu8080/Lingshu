"""处置工具工厂：标准/快速共用、授权门控、载体一致性。

2026-12-14 检查发现：处置工具此前内联在 Orchestrator 闭包里，Captain 拿不到，
而 IR 收尾闸门对「目标要求清除/加固」强制要求复测通过的处置动作——fast+IR
必然无法成功收尾。抽成工厂后两种模式共用，本文件锁定该契约。
"""
from __future__ import annotations

import ast
import asyncio
import inspect
import tempfile
import unittest
from pathlib import Path

from core.TaskState import MissionState, MissionStore, Phase
from Tools.ContainmentTool import create_containment_tools


def _mission(*, mode: str = "incident_response", approved: bool = False,
             target_kind: str = "network") -> MissionState:
    mission = MissionState(
        target="10.8.128.122", goal="清除 webshell", authorized=True,
        mission_mode=mode,
        target_spec={"kind": target_kind, "host": "10.8.128.122"},
    )
    mission.containment_approved = approved
    if mode == "incident_response":
        mission.transition(Phase.IR_IDENTIFICATION, "进入IR")
    return mission


class FactoryShapeTest(unittest.TestCase):
    def test_exports_three_tools(self) -> None:
        mission = _mission()
        with tempfile.TemporaryDirectory() as temp:
            tools = create_containment_tools(
                mission=mission, store=MissionStore(Path(temp) / "m.json"),
            )
        self.assertEqual(
            sorted(t.name for t in tools),
            ["contain_apply", "contain_preview", "contain_revert"],
        )

    def test_both_dispatchers_use_factory(self) -> None:
        import agent.Captain as captain
        import agent.Orchestrator as orchestrator

        self.assertIn(
            "create_containment_tools",
            inspect.getsource(captain.create_fast_captain_agent),
        )
        orch_src = inspect.getsource(orchestrator.create_orchestrator_agent)
        self.assertIn("create_containment_tools", orch_src)
        # 内联闭包必须彻底移除，否则两份实现会漂移
        self.assertNotIn("async def contain_apply", orch_src)


class GateTest(unittest.TestCase):
    def _apply_tool(self, mission: MissionState):
        with tempfile.TemporaryDirectory() as temp:
            tools = create_containment_tools(
                mission=mission, store=MissionStore(Path(temp) / "m.json"),
            )
        return next(t for t in tools if t.name == "contain_apply")

    def _text(self, coro) -> str:
        return asyncio.run(coro).content[0].text

    def test_unauthorized_rejected(self) -> None:
        tool = self._apply_tool(_mission(approved=False))
        text = self._text(tool.call(kind="remove_file", target="/var/www/x.php"))
        self.assertIn("未授权处置", text)

    def test_network_target_needs_ssh_credentials(self) -> None:
        # 已授权但没有 SSH 凭据：不能在本机"假执行"
        tool = self._apply_tool(_mission(approved=True, target_kind="network"))
        text = self._text(tool.call(kind="remove_file", target="/var/www/x.php"))
        self.assertIn("未配置目标 SSH 凭据", text)

    def test_archive_target_not_blocked_by_remote_check(self) -> None:
        # 本机取证类目标（archive/directory）不受远程凭据限制
        tool = self._apply_tool(_mission(approved=True, target_kind="archive"))
        text = self._text(tool.call(kind="remove_file", target="/tmp/evidence/x"))
        self.assertNotIn("未配置目标 SSH 凭据", text)


class PromptTest(unittest.TestCase):
    def test_captain_prompt_documents_containment(self) -> None:
        from agent.prompt_loader import load_prompt

        prompt = load_prompt("FAST_CAPTAIN")
        self.assertIn("contain_apply", prompt)
        self.assertIn("创建任务时确认", prompt)


if __name__ == "__main__":
    unittest.main()


class TokenUsageSummaryTest(unittest.TestCase):
    """会话级 Token 用量：控制台会话条直接展示，不能因无记录而报错。"""

    def test_empty_session_returns_zeros(self) -> None:
        from core.token_usage import session_usage

        data = session_usage(999999, "no-such-session")
        self.assertEqual(data["total_tokens"], 0)
        self.assertEqual(data["calls"], 0)

    def test_blank_session_id_returns_zeros(self) -> None:
        from core.token_usage import session_usage

        data = session_usage(1, "")
        self.assertEqual(data["total_tokens"], 0)
        self.assertEqual(data["session_id"], "")

    def test_total_is_input_plus_output(self) -> None:
        # 用量表存 users.db：把 core.auth.DB_PATH 指到临时库，避免污染真实数据
        from unittest.mock import patch

        from core import auth, token_usage

        with tempfile.TemporaryDirectory() as temp:
            with patch.object(auth, "DB_PATH", Path(temp) / "users.db"):
                token_usage._init_table()
                token_usage.record_token_usage(
                    user_id=7, session_id="s1", role="orchestrator",
                    provider="p", model_name="m",
                    input_tokens=120, output_tokens=30,
                )
                data = token_usage.session_usage(7, "s1")
                self.assertEqual(data["input_tokens"], 120)
                self.assertEqual(data["output_tokens"], 30)
                self.assertEqual(data["total_tokens"], 150)
                self.assertEqual(data["calls"], 1)
                # 其他用户看不到这条记录（按 user_id 隔离）
                self.assertEqual(token_usage.session_usage(8, "s1")["total_tokens"], 0)
