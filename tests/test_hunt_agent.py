"""Hunt 角色装配：只读优先，工具面刻意做窄。

蓝队检索专家不该拿到能做破坏的东西——所以它的工具面里不能出现写操作、
网络工具或任何 MCP 攻击面。
"""
from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from agent.Hunt import HUNT_EXPERT, create_hunt_agent


def _tool_names(agent) -> set[str]:
    schemas = asyncio.run(agent.toolkit.get_tool_schemas())
    if isinstance(schemas, dict) and "tools" in schemas:
        return {item["function"]["name"] for item in schemas["tools"]}
    return {item["function"]["name"] for item in schemas}


class HuntAgentTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _build(self, **kwargs):
        defaults = dict(
            model=SimpleNamespace(),
            workdir=self.temp.name,
            timeout=5,
        )
        defaults.update(kwargs)
        return create_hunt_agent(**defaults)

    def test_toolbox_is_read_only(self) -> None:
        agent = self._build()
        names = _tool_names(agent)
        self.assertIn("scoped_shell", names)
        self.assertIn("list_available_tools", names)
        # 没有写/网络类能力
        for forbidden in ("workspace_write", "nmap", "msfconsole", "submit_flag"):
            self.assertNotIn(forbidden, names)

    def test_workspace_tools_only_when_root_given(self) -> None:
        plain = self._build()
        self.assertNotIn("workspace_read", _tool_names(plain))

        with_root = self._build(workspace_root=str(Path(self.temp.name)))
        self.assertIn("workspace_read", _tool_names(with_root))

    def test_prompt_states_read_only_red_line(self) -> None:
        agent = self._build()
        self.assertEqual(agent.name, HUNT_EXPERT)
        self.assertIn("只做一件事", agent._system_prompt)
        self.assertIn("不改任何文件", agent._system_prompt)


if __name__ == "__main__":
    unittest.main()
