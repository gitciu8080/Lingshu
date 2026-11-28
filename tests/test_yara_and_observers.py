"""检测工程两件欠账：YARA 扫描的路径边界，与观测对象"登记不出网"。

YARA 是 detect/hunt 共用的执行原语，路径必须锁在会话工作区内——否则模型
可以把规则文件指向 /etc 或把目标指向系统目录，等于给了个任意文件读取。

`register_observer` 是 IR 双轨范围的原语：登记攻击者 IP 供处置引用，
但**绝不赋予出网权限**。这条不变量没测试就是纸面上的。
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from Tools import Yara
from Tools.ScopeRegistry import ScopeRegistry


class YaraPathBoundaryTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "rules.yar").write_text("rule demo { condition: true }", encoding="utf-8")
        (self.root / "sample.bin").write_bytes(b"MZ\x90\x00demo")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_relative_paths_resolve_inside_root(self) -> None:
        result = __import__("asyncio").run(
            Yara.scan("rules.yar", "sample.bin", root=self.root, runner=lambda *_: ""),
        )
        self.assertTrue(result["available"])
        self.assertEqual(len(result["matches"]), 0)

    def test_absolute_path_outside_root_rejected(self) -> None:
        with self.assertRaises(Yara.YaraError):
            __import__("asyncio").run(
                Yara.scan("/etc/passwd", "sample.bin", root=self.root, runner=lambda *_: ""),
            )
        with self.assertRaises(Yara.YaraError):
            __import__("asyncio").run(
                Yara.scan("rules.yar", "/etc/hosts", root=self.root, runner=lambda *_: ""),
            )

    def test_escape_via_dotdot_rejected(self) -> None:
        with self.assertRaises(Yara.YaraError):
            __import__("asyncio").run(
                Yara.scan("../rules.yar", "sample.bin", root=self.root, runner=lambda *_: ""),
            )

    def test_missing_file_rejected(self) -> None:
        with self.assertRaises(Yara.YaraError):
            __import__("asyncio").run(
                Yara.scan("nope.yar", "sample.bin", root=self.root, runner=lambda *_: ""),
            )

    def test_output_parsing_collects_rule_tags_and_strings(self) -> None:
        raw = "demo_rule [malware,trojan] /tmp/x/sample.bin\n  0x0:$a: MZ demo\n"
        matches = Yara._parse_output(raw)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["rule"], "demo_rule")
        self.assertEqual(matches[0]["tags"], ["malware", "trojan"])
        self.assertEqual(matches[0]["target"], "/tmp/x/sample.bin")
        self.assertEqual(len(matches[0]["strings"]), 1)

    def test_scan_reports_unavailable_without_binary(self) -> None:
        original = Yara.yara_available
        Yara.yara_available = lambda: False
        try:
            result = __import__("asyncio").run(
                Yara.scan("rules.yar", "sample.bin", root=self.root),
            )
        finally:
            Yara.yara_available = original
        self.assertFalse(result["available"])
        self.assertIn("未安装 yara", result["message"])


class ObserverScopeTest(unittest.TestCase):
    def test_observer_registration_does_not_grant_egress(self) -> None:
        registry = ScopeRegistry()
        registry.add_base_target("10.0.0.5")
        note = registry.register_observer(
            "45.33.32.156", role="attacker-infra", evidence="C2 回连地址",
        )
        self.assertTrue(note.startswith("[登记]"))
        self.assertTrue(registry.is_observer("45.33.32.156"))
        # 关键不变量：登记 ≠ 授权出网
        self.assertFalse(registry.is_ip_allowed("45.33.32.156"))
        self.assertFalse(registry.is_any_target_in_command("curl http://45.33.32.156/"))

    def test_observer_is_idempotent_and_audited_in_snapshot(self) -> None:
        registry = ScopeRegistry()
        registry.register_observer("45.33.32.156", source="attack")
        again = registry.register_observer("45.33.32.156", source="hunt")
        self.assertTrue(again.startswith("[已存在]"))
        snapshot = registry.snapshot()
        self.assertIn("45.33.32.156", snapshot["observers"])
        self.assertNotIn("45.33.32.156", snapshot["ips"])

    def test_invalid_address_rejected(self) -> None:
        with self.assertRaises(ValueError):
            ScopeRegistry().register_observer("not-an-ip")

    def test_restore_observer_preserves_first_seen_and_does_not_grant_egress(self) -> None:
        registry = ScopeRegistry()
        registry.restore_observer("45.33.32.156", {
            "role": "attacker-infra",
            "evidence": "IR IOC",
            "source": "Orchestrator",
            "first_seen": "2026-01-01T00:00:00",
            "last_seen": "2026-01-02T00:00:00",
        })
        self.assertTrue(registry.is_observer("45.33.32.156"))
        self.assertFalse(
            registry.is_target_allowed("45.33.32.156"),
            "恢复观测对象不能顺带授予出网",
        )
        record = registry.observers()["45.33.32.156"]
        self.assertEqual(record["first_seen"], "2026-01-01T00:00:00")
        self.assertEqual(record["evidence"], "IR IOC")

    def test_restore_observer_ignores_invalid_ip(self) -> None:
        registry = ScopeRegistry()
        registry.restore_observer("not-an-ip", {"role": "x"})
        self.assertEqual(registry.observers(), {})


if __name__ == "__main__":
    unittest.main()
