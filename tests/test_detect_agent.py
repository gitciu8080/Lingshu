"""Detect 角色：唯一的写权限必须锁死在 rules/ 目录。

检测工程师要能产出规则，但那是整个蓝队侧唯一的写能力。写路径、文件名、
内容形状三道都要钉住，否则等于开了个任意文件写入。
"""
from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from agent.Detect import DETECT_EXPERT, create_detect_agent
from Tools import Yara


def _tool_names(agent) -> set[str]:
    schemas = asyncio.run(agent.toolkit.get_tool_schemas())
    if isinstance(schemas, dict) and "tools" in schemas:
        return {item["function"]["name"] for item in schemas["tools"]}
    return {item["function"]["name"] for item in schemas}


class WriteRuleTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_rule_lands_in_rules_dir(self) -> None:
        saved = Yara.write_rule(
            self.root, "linux_reverse_shell", "rule linux_reverse_shell { condition: true }",
        )
        self.assertTrue(saved["path"].endswith("/rules/linux_reverse_shell.yar"))
        self.assertTrue((self.root / "rules" / "linux_reverse_shell.yar").is_file())
        self.assertEqual(len(Yara.list_rules(self.root)), 1)

    def test_subpath_and_absolute_names_rejected(self) -> None:
        for name in ("../evil", "sub/evil", "/etc/evil", "", "a" * 80):
            with self.assertRaises(Yara.YaraError, msg=name):
                Yara.write_rule(self.root, name, "rule x { condition: true }")

    def test_content_must_define_a_rule(self) -> None:
        with self.assertRaises(Yara.YaraError):
            Yara.write_rule(self.root, "empty", "just a comment")

    def test_oversized_rule_rejected(self) -> None:
        with self.assertRaises(Yara.YaraError):
            Yara.write_rule(self.root, "big", "rule x { condition: true }\n" + "a" * 20001)


class DetectAgentTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_toolbox_writes_rules_but_has_no_network(self) -> None:
        agent = create_detect_agent(
            SimpleNamespace(), workdir=self.temp.name, timeout=5,
            workspace_root=self.temp.name,
        )
        self.assertEqual(agent.name, DETECT_EXPERT)
        names = _tool_names(agent)
        self.assertIn("write_rule", names)
        self.assertIn("yara_scan", names)
        for forbidden in ("nmap", "msfconsole", "submit_flag"):
            self.assertNotIn(forbidden, names)

    def test_prompt_requires_self_validation(self) -> None:
        agent = create_detect_agent(
            SimpleNamespace(), workdir=self.temp.name, timeout=5,
        )
        self.assertIn("自验", agent._system_prompt)
        self.assertIn("扫不中就改规则", agent._system_prompt)


if __name__ == "__main__":
    unittest.main()
