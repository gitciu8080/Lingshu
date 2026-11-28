"""处置通道（containment）回归：目录封闭、同意权、回滚。

这是唯一能改本机状态的通道，所以三道闸门都要钉死：
- 只接受目录内的动作，参数类型校验后拼命令，不接受自由文本；
- 没有操作员同意一律拒绝执行（Agent 无法自行授权）；
- 可逆动作必须登记回滚命令，不可逆动作明确拒绝自动执行。
"""
from __future__ import annotations

import asyncio
import unittest

from Tools import Containment as containment
from Tools.Containment import ContainmentError


class PlanBuilderTest(unittest.TestCase):
    def test_block_ip_builds_drop_and_rollback(self) -> None:
        plan = containment.build_plan("block_ip", "45.33.32.156")
        self.assertEqual(plan.command, "iptables -I INPUT -s 45.33.32.156 -j DROP")
        self.assertEqual(plan.rollback, "iptables -D INPUT -s 45.33.32.156 -j DROP")
        self.assertTrue(plan.reversible)

    def test_invalid_ip_rejected(self) -> None:
        with self.assertRaises(ContainmentError):
            containment.build_plan("block_ip", "not-an-ip")

    def test_unknown_action_rejected(self) -> None:
        with self.assertRaises(ContainmentError):
            containment.build_plan("rm_rf", "/tmp/x")

    def test_quarantine_file_moves_into_quarantine_dir(self) -> None:
        plan = containment.build_plan("quarantine_file", "/srv/www/upload/shell.php")
        self.assertIn("mv", plan.command)
        self.assertIn("/var/quarantine", plan.command)
        self.assertIn(".quarantine", plan.command)
        self.assertTrue(plan.rollback.startswith("mv "))

    def test_system_directory_cannot_be_quarantined(self) -> None:
        for path in ("/", "/etc", "/usr", "/var"):
            with self.assertRaises(ContainmentError, msg=path):
                containment.build_plan("quarantine_file", path)

    def test_relative_path_rejected(self) -> None:
        with self.assertRaises(ContainmentError):
            containment.build_plan("quarantine_file", "uploads/shell.php")

    def test_kill_process_marks_irreversible_and_rejects_init(self) -> None:
        plan = containment.build_plan("kill_process", 4321)
        self.assertFalse(plan.reversible)
        self.assertEqual(plan.rollback, "")
        for pid in (0, 1):
            with self.assertRaises(ContainmentError):
                containment.build_plan("kill_process", pid)


class ConsentGateTest(unittest.TestCase):
    def test_execute_refused_without_consent(self) -> None:
        plan = containment.build_plan("block_ip", "45.33.32.156")
        with self.assertRaises(ContainmentError):
            asyncio.run(containment.execute_plan(plan, approved=False))

    def test_execute_runs_with_consent_through_injected_runner(self) -> None:
        plan = containment.build_plan("block_ip", "45.33.32.156")
        seen: list[str] = []

        def fake_runner(command: str) -> dict:
            seen.append(command)
            return {"returncode": 0}

        result = asyncio.run(
            containment.execute_plan(plan, approved=True, runner=fake_runner),
        )
        self.assertEqual(seen, [plan.command])
        self.assertEqual(result["result"]["returncode"], 0)

    def test_kill_process_never_auto_executes(self) -> None:
        plan = containment.build_plan("kill_process", 4321)
        with self.assertRaises(ContainmentError):
            asyncio.run(
                containment.execute_plan(plan, approved=True, runner=lambda _c: {}),
            )

    def test_consent_registry_is_session_scoped(self) -> None:
        containment.grant_consent("sess-a")
        try:
            self.assertTrue(containment.has_consent("sess-a"))
            self.assertFalse(containment.has_consent("sess-b"))
        finally:
            containment.revoke_consent("sess-a")
        self.assertFalse(containment.has_consent("sess-a"))


if __name__ == "__main__":
    unittest.main()
