"""Hunt（威胁狩猎）取证能力：范围目标、只读白名单、IR 远程取证模式。"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from agent.Hunt import build_hunt_prompt
from Tools.ScopeRegistry import ScopeRegistry
from Tools.tooling import _check_read_only_command, create_scoped_shell_tool

TARGET = "10.8.128.122"


def _text(result) -> str:
    blocks = getattr(result, "content", None)
    if isinstance(blocks, list):
        return "\n".join(
            str(getattr(block, "text", "") or block) for block in blocks
        )
    return str(result)


class ReadOnlyWhitelistTest(unittest.TestCase):
    def test_local_forensics_commands_are_allowed(self) -> None:
        for command in (
            "ps aux | grep ssh",
            "ss -lntp",
            "netstat -anp",
            "journalctl -u ssh --since today",
            'awk -F: "{print $1}" /etc/passwd | sort',
            "ls -l /usr/bin/ssh 2>&1",
            "command -v ssh",
            "cat /etc/passwd 2>/dev/null",
            "tcpdump -r /tmp/a.pcap -nn | head",
        ):
            self.assertIsNone(
                _check_read_only_command(command),
                msg=f"应放行：{command}",
            )

    def test_write_redirection_still_rejected(self) -> None:
        for command in (
            "cat /etc/passwd > out.txt",
            "grep -n root /etc/passwd > /tmp/x",
            "cat /etc/passwd >> log.txt",
        ):
            self.assertIsNotNone(
                _check_read_only_command(command),
                msg=f"应拒绝：{command}",
            )

    def test_unknown_binary_still_rejected(self) -> None:
        self.assertIsNotNone(_check_read_only_command("curl -sI http://10.8.128.122/"))


class HuntPromptTest(unittest.TestCase):
    def test_read_only_prompt_has_no_ir_section(self) -> None:
        prompt = build_hunt_prompt(read_only=True, target=TARGET, workdir="/tmp")
        # HUNT.md 正文会提到该模式名（指向说明），但追加段不得出现
        self.assertNotIn("本次任务已启用", prompt)

    def test_ir_prompt_declares_remote_forensics(self) -> None:
        prompt = build_hunt_prompt(read_only=False, target=TARGET, workdir="/tmp")
        self.assertIn("应急响应远程取证模式", prompt)
        self.assertIn(TARGET, prompt)
        self.assertIn("ssh", prompt)
        # 边界仍然写明：仍受范围校验与灰区裁决约束
        self.assertIn("范围校验", prompt)


class HuntShellScopeTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.workdir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    async def test_runs_local_forensics_with_ps(self) -> None:
        tool = create_scoped_shell_tool(
            TARGET, self.workdir, 10, role="hunt", read_only=True,
        )
        output = _text(await tool(command="ps aux 2>&1 | head -2"))
        self.assertIn("PID", output.upper())

    async def test_missing_target_error_names_mission_target(self) -> None:
        """回归：范围校验目标必须是任务目标，不能是工作目录。

        该会话里的原始报错是「授权目标原文：<WorkDir/...>/6962a24b」——Hunt 因此
        连 `ls -l /usr/bin/ssh` 都被判成越界网络命令。
        """
        tool = create_scoped_shell_tool(
            TARGET, self.workdir, 10, role="hunt", read_only=False,
        )
        with self.assertRaises(PermissionError) as ctx:
            await tool(command="ls -l /usr/bin/ssh")
        message = str(ctx.exception)
        self.assertIn("必须显式包含", message)
        self.assertIn(TARGET, message)
        self.assertNotIn("WorkDir", message)

    async def test_command_with_mission_target_passes(self) -> None:
        """带上任务目标后，探针命令可通过校验并执行（会话里正是这一跳被卡住）。"""
        registry = ScopeRegistry()
        registry.add_base_target(TARGET)
        tool = create_scoped_shell_tool(
            TARGET, self.workdir, 10, registry=registry, role="hunt", read_only=False,
        )
        output = _text(await tool(command=f"ls -l /usr/bin/ssh {TARGET}"))
        self.assertIn("/usr/bin/ssh", output)

    async def test_ir_mode_allows_ssh(self) -> None:
        """IR 模式下允许 ssh（只读白名单在非 IR 模式仍会拦，见上）。"""
        registry = ScopeRegistry()
        registry.add_base_target(TARGET)
        tool = create_scoped_shell_tool(
            TARGET, self.workdir, 10, registry=registry, role="hunt", read_only=False,
        )
        output = _text(await tool(
            command=f"ssh -o BatchMode=yes -o ConnectTimeout=3 togie@{TARGET} true",
        ))
        # 连不上时返回码非 0，但必须已经越过校验层（不再是"只读白名单"拒绝）
        self.assertNotIn("只读 Shell", output)
        self.assertNotIn("不在只读白名单", output)


if __name__ == "__main__":
    unittest.main()
