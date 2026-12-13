"""Hunt / Detect 取证角色（合并自 6 个历史测试文件）。

本文件由分批测试整合生成：各组用例保持原样，仅合并 import 与顶层命名，
重名符号以 `<来源模块>__<原名>` 前缀区分。
"""
from __future__ import annotations

from Tools import LogTimeline
from Tools import Yara
from Tools.ScopeRegistry import ScopeRegistry
from Tools.tooling import LazyAgent
from Tools.tooling import _check_read_only_command, create_scoped_shell_tool
from agent.Detect import DETECT_EXPERT, create_detect_agent
from agent.Hunt import HUNT_EXPERT, create_hunt_agent
from agent.Hunt import build_hunt_prompt
from main import (
    _ITER_BUDGET_MAX_FORENSIC, _IR_ITER_BONUS, _forensic_iters, _max_react_iters,
)
from pathlib import Path
from types import SimpleNamespace
import asyncio
import tempfile
import unittest


# ── 来源: test_hunt_agent.py — Hunt 角色装配：只读优先，工具面刻意做窄。 ──
#    
#    蓝队检索专家不该拿到能做破坏的东西——所以它的工具面里不能出现写操作、
#    网络工具或任何 MCP 攻击面。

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


# ── 来源: test_hunt_budget.py — Hunt/Detect 迭代预算：公式接线、IR 加成、取证上限、角色兜底。 ──

class ForensicBudgetTest(unittest.TestCase):
    def test_hunt_and_detect_are_in_budget_table(self) -> None:
        # 未配角色此前会 KeyError；现在必须能算出数
        for role in ("hunt", "detect"):
            value = _max_react_iters("network", role, "complex", 6, "min")
            self.assertGreaterEqual(value, 20, f"{role} 预算过低: {value}")

    def test_unknown_role_falls_back_instead_of_keyerror(self) -> None:
        self.assertGreaterEqual(_max_react_iters("network", "no-such-role"), 12)

    def test_forensic_budget_grows_with_plan_and_ir_bonus(self) -> None:
        base = _forensic_iters("hunt", "archive", "complex", 0, "min", "")
        with_plan = _forensic_iters("hunt", "archive", "complex", 12, "min", "")
        ir = _forensic_iters("hunt", "archive", "complex", 12, "min", "incident_response")
        self.assertGreater(with_plan, base)
        self.assertEqual(ir, min(_ITER_BUDGET_MAX_FORENSIC, with_plan + _IR_ITER_BONUS))

    def test_forensic_cap_can_exceed_general_max(self) -> None:
        # 通用上限 40；取证类允许到 60
        general = _max_react_iters("archive", "attack", "complex", 40, "max")
        forensic = _forensic_iters("hunt", "archive", "complex", 40, "max", "incident_response")
        self.assertLessEqual(general, 40)
        self.assertGreater(forensic, 40)
        self.assertLessEqual(forensic, _ITER_BUDGET_MAX_FORENSIC)

    def test_simple_complexity_still_capped_low(self) -> None:
        self.assertLessEqual(_forensic_iters("hunt", "network", "simple", 4, "min", ""), 24)

class LazyAgentProxyTest(unittest.TestCase):
    def test_react_config_proxy_none_before_materialization(self) -> None:
        lazy = LazyAgent("x", lambda: None)
        self.assertIsNone(lazy.react_config)
        self.assertIsNone(lazy.state)
        self.assertFalse(lazy.loaded)

class ForensicWiringTest(unittest.TestCase):
    def test_hunt_factory_receives_max_iters(self) -> None:
        """构造点必须显式传 max_iters（此前依赖默认 12）。"""
        import inspect

        from agent.Hunt import create_hunt_agent
        from agent.Detect import create_detect_agent

        for factory in (create_hunt_agent, create_detect_agent):
            signature = inspect.signature(factory)
            self.assertIn("max_iters", signature.parameters)
            self.assertEqual(signature.parameters["max_iters"].default, 12)


# ── 来源: test_hunt_capability.py — Hunt（威胁狩猎）取证能力：范围目标、只读白名单、IR 远程取证模式。 ──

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


# ── 来源: test_detect_agent.py — Detect 角色：唯一的写权限必须锁死在 rules/ 目录。 ──
#    
#    检测工程师要能产出规则，但那是整个蓝队侧唯一的写能力。写路径、文件名、
#    内容形状三道都要钉住，否则等于开了个任意文件写入。

def _test_detect_agent__tool_names(agent) -> set[str]:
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
        names = _test_detect_agent__tool_names(agent)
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


# ── 来源: test_log_timeline.py — 时间线构建：跨文件可靠排序，路径锁在工作区。 ──
#    
#    Hunt 的报告格式要求时间线，此前只能让模型用 grep/sort 手搓——不同日志的
#    时间戳格式不同，跨文件排序不可靠。这里只做一件事：把多来源归一成一条流。

class BuildTimelineTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "auth.log").write_text(
            "Nov 28 10:12:03 sshd[1]: Failed password for root\n"
            "Nov 28 10:12:09 sshd[1]: Accepted password for ops\n"
            "no timestamp here\n",
            encoding="utf-8",
        )
        (self.root / "app.log").write_text(
            "2026-11-28T10:12:05 app: 上传 shell.php\n"
            "2026-11-28 10:12:07 app: 执行命令\n",
            encoding="utf-8",
        )
        (self.root / "audit.log").write_text(
            "type=EXECVE msg=audit(1764300000.123:45): argc=2\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_merges_sources_in_time_order(self) -> None:
        result = LogTimeline.build_timeline(
            ["auth.log", "app.log"], root=self.root,
        )
        times = [event["time"] for event in result["events"]]
        self.assertEqual(times, sorted(times), "跨文件必须按时间排序")
        self.assertEqual({event["source"] for event in result["events"]},
                         {"auth.log", "app.log"})
        self.assertGreaterEqual(result["total"], 4)

    def test_pattern_filters_lines(self) -> None:
        result = LogTimeline.build_timeline(
            ["auth.log"], root=self.root, pattern="failed",
        )
        self.assertEqual(len(result["events"]), 1)
        self.assertIn("Failed password", result["events"][0]["text"])

    def test_since_until_window(self) -> None:
        result = LogTimeline.build_timeline(
            ["app.log"], root=self.root,
            since="2026-11-28 10:12:06", until="2026-11-28 10:12:08",
        )
        self.assertEqual(len(result["events"]), 1)
        self.assertIn("执行命令", result["events"][0]["text"])

    def test_auditd_epoch_timestamp(self) -> None:
        result = LogTimeline.build_timeline(["audit.log"], root=self.root)
        self.assertEqual(len(result["events"]), 1)
        self.assertEqual(result["events"][0]["source"], "audit.log")

    def test_directory_expands_and_limit_marks_truncation(self) -> None:
        result = LogTimeline.build_timeline(["."], root=self.root, limit=2)
        self.assertEqual(result["returned"], 2)
        self.assertTrue(result["truncated"])

    def test_path_escape_rejected(self) -> None:
        for bad in ("/etc/passwd", "../outside.log"):
            with self.assertRaises(LogTimeline.TimelineError, msg=bad):
                LogTimeline.build_timeline([bad], root=self.root)


# ── 来源: test_yara_and_observers.py — 检测工程两件欠账：YARA 扫描的路径边界，与观测对象"登记不出网"。 ──
#    
#    YARA 是 detect/hunt 共用的执行原语，路径必须锁在会话工作区内——否则模型
#    可以把规则文件指向 /etc 或把目标指向系统目录，等于给了个任意文件读取。
#    
#    `register_observer` 是 IR 双轨范围的原语：登记攻击者 IP 供处置引用，
#    但**绝不赋予出网权限**。这条不变量没测试就是纸面上的。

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
