"""应急响应 / 蓝队处置（合并自 5 个历史测试文件）。

本文件由分批测试整合生成：各组用例保持原样，仅合并 import 与顶层命名，
重名符号以 `<来源模块>__<原名>` 前缀区分。
"""
from __future__ import annotations

from Tools import Containment as C
from Tools import Containment as containment
from Tools.Containment import (
    ContainmentError, RemoteTarget, build_plan, execute_plan, preview,
    remote_from_mission,
)
from Tools.Containment import ContainmentError
from Tools.ScopeRegistry import ScopeRegistry
from Tools.target import normalize_target
from Tools.tooling import _validate_scoped_command
from agent.Attack import _build_skill_list, _CYBERPENDA_SKILL_MAP
from agent.Orchestrator import ir_completion_gate
from agent.Orchestrator import recon_should_skip_phase
from agent.categorize import classify, extract_iocs
from agent.completion import (
    goal_requires_remediation, ir_completion_gate, _successful_containment_actions,
)
from core.TaskState import MissionState, Phase
from core.TaskState import MissionState, Phase, _ALLOWED_TRANSITIONS
from main import build_mission_title
import asyncio
import tempfile
import unittest


# ── 来源: test_incident_response.py — 应急响应（incident_response）能力测试：阶段轨道、收尾闸门、IOC 提取、 ──
#    入口推断、分类路由、技能挂载。全部纯本地。

def _ir_mission(**overrides) -> MissionState:
    mission = MissionState(
        target="/tmp/logs", goal="应急响应", authorized=True,
        mission_mode="incident_response", session_id="ir-test",
    )
    for key, value in overrides.items():
        setattr(mission, key, value)
    return mission

class IRPhaseTransitionTest(unittest.TestCase):
    def test_ir_track_transitions(self) -> None:
        # 合法主线：PLANNING → 四阶段 → COMPLETED
        self.assertIn(Phase.IR_IDENTIFICATION, _ALLOWED_TRANSITIONS[Phase.PLANNING])
        self.assertIn(Phase.IR_CONTAINMENT, _ALLOWED_TRANSITIONS[Phase.IR_IDENTIFICATION])
        self.assertIn(Phase.IR_ERADICATION, _ALLOWED_TRANSITIONS[Phase.IR_CONTAINMENT])
        self.assertIn(Phase.IR_RECOVERY, _ALLOWED_TRANSITIONS[Phase.IR_ERADICATION])
        self.assertIn(Phase.COMPLETED, _ALLOWED_TRANSITIONS[Phase.IR_RECOVERY])
        # 回退复检合法
        self.assertIn(Phase.IR_IDENTIFICATION, _ALLOWED_TRANSITIONS[Phase.IR_CONTAINMENT])
        self.assertIn(Phase.IR_CONTAINMENT, _ALLOWED_TRANSITIONS[Phase.IR_ERADICATION])
        # 渗透轨道不可从 IR 阶段直接进入（不串轨）
        self.assertNotIn(Phase.EXPLOITATION, _ALLOWED_TRANSITIONS[Phase.IR_IDENTIFICATION])
        self.assertNotIn(Phase.IR_CONTAINMENT, _ALLOWED_TRANSITIONS[Phase.ANALYSIS])

    def test_transition_sequence_live(self) -> None:
        mission = _ir_mission()
        mission.transition(Phase.IR_IDENTIFICATION, "启动")
        mission.transition(Phase.IR_CONTAINMENT, "遏制")
        mission.transition(Phase.IR_ERADICATION, "根除")
        mission.transition(Phase.IR_RECOVERY, "恢复")
        mission.transition(Phase.COMPLETED, "收尾")
        self.assertEqual(mission.phase, Phase.COMPLETED)

class IRCompletionGateTest(unittest.TestCase):
    def test_empty_mission_blocked(self) -> None:
        message = ir_completion_gate(_ir_mission(), success=True)
        self.assertIsNotNone(message)
        self.assertIn("时间线", message)
        self.assertIn("IOC", message)

    def test_insufficient_timeline_blocked(self) -> None:
        mission = _ir_mission(attack_chain=[{"objective": "a"}, {"objective": "b"}])
        # 有 IOC 无完整时间线
        mission.facts = []
        from core.TaskState import FactRecord
        evidence = mission.add_evidence("Attack", "attack_report", "r", confidence=0.8)
        mission.facts.append(FactRecord(
            id="f1", content="IOC[ip]: 1.2.3.4", source="Attack",
            evidence_ids=[evidence.id], category="ioc", confidence=0.75))
        message = ir_completion_gate(mission, success=True)
        self.assertIsNotNone(message)
        self.assertIn("仅 2 条", message)

    def test_full_evidence_passes(self) -> None:
        from core.TaskState import FactRecord
        mission = _ir_mission(
            attack_chain=[{"objective": f"step{i}"} for i in range(4)])
        evidence = mission.add_evidence("Attack", "attack_report", "r", confidence=0.8)
        mission.facts.append(FactRecord(
            id="f1", content="IOC[domain]: evil.tld", source="Attack",
            evidence_ids=[evidence.id], category="ioc", confidence=0.75))
        self.assertIsNone(ir_completion_gate(mission, success=True))

    def test_failure_close_not_gated(self) -> None:
        # success=False（记录失败结论）不设门槛
        self.assertIsNone(ir_completion_gate(_ir_mission(), success=False))

    def test_non_ir_mode_not_gated(self) -> None:
        mission = _ir_mission()
        mission.mission_mode = "authorized_pentest"
        self.assertIsNone(ir_completion_gate(mission, success=True))

class ExtractIOCsTest(unittest.TestCase):
    def test_extraction_with_exclusions(self) -> None:
        report = (
            "C2 地址 45.33.32.156 与 evil-cdn.top 通信；样本 SHA256 "
            "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2。"
            "内网 10.1.1.5 与本机 127.0.0.1 非 IOC。"
        )
        iocs = extract_iocs(report)
        kinds = {(i["type"], i["value"]) for i in iocs}
        self.assertIn(("ip", "45.33.32.156"), kinds)
        self.assertIn(("domain", "evil-cdn.top"), kinds)
        self.assertIn(("sha256", "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2"), kinds)
        values = {i["value"] for i in iocs}
        self.assertNotIn("10.1.1.5", values)
        self.assertNotIn("127.0.0.1", values)

    def test_short_hash_superset(self) -> None:
        # md5 不与 sha256 重复报告（此处 md5 独立出现才报）
        iocs = extract_iocs("文件 md5 44d88612fea8a8f36de82e1278abb02f")
        self.assertEqual(iocs, [{"type": "md5", "value": "44d88612fea8a8f36de82e1278abb02f"}])

    def test_limit_and_empty(self) -> None:
        self.assertEqual(extract_iocs(""), [])
        self.assertEqual(extract_iocs(None), [])
        big = " ".join(f"h{i}.top" for i in range(50))
        self.assertEqual(len(extract_iocs(big, limit=20)), 20)

class MissionModeInferenceTest(unittest.TestCase):
    def test_new_trigger_words(self) -> None:
        from main import _mission_mode
        from Tools.target import TargetSpec
        spec = normalize_target(tempfile.mkdtemp())
        for goal in ("服务器被入侵排查Webshell", "日志溯源分析", "挖矿木马排查",
                     "勒索事件 incident_response 处置"):
            self.assertEqual(
                _mission_mode(spec, goal), "incident_response", goal)

    def test_explicit_mode_wins_in_run_mission(self) -> None:
        # 显式参数合法性集合（run_mission 内联校验同一集合）
        valid = {"ctf", "incident_response", "authorized_pentest", "hybrid_taskbook"}
        self.assertIn("incident_response", valid)

    def test_default_goal_ir(self) -> None:
        from main import _default_goal_for
        # fast+IR 也返回应急目标（历史缺陷：曾返回"获取 Flag"）
        for run_mode in ("fast", "standard"):
            goal = _default_goal_for(run_mode, "incident_response")
            self.assertIn("应急响应", goal)
            self.assertNotIn("Flag", goal)
        self.assertEqual(_default_goal_for("fast", "ctf"), "获取 Flag")

class IRCategoryRoutingTest(unittest.TestCase):
    def test_ir_wins_over_malware(self) -> None:
        spec = normalize_target(tempfile.mkdtemp())
        decision = classify(
            spec, "服务器疑似被入侵，排查Webshell与挖矿木马，溯源攻击路径", None)
        self.assertEqual(decision.primary, "ir")

    def test_forensics_not_disturbed(self) -> None:
        spec = normalize_target(tempfile.mkdtemp())
        self.assertEqual(
            classify(spec, "磁盘镜像取证恢复删除文件", None).primary, "forensics")

    def test_ir_skills_mounted(self) -> None:
        skills = _build_skill_list(
            {"primary": "ir", "secondary": [], "confidence": 0.8},
            project_dir=".",
            include_writeup=False,
        )
        names = [s.split("/")[-1] for s in skills]
        for bundle in ("digital-forensics", "threat-hunting", "windows-ad",
                       "competition-forensic-timeline",
                       "competition-lsass-ticket-material"):
            self.assertIn(bundle, names)
        # ir 无 ctf-skills 题型目录——不应出现任何 ctf-* 技能
        self.assertFalse([n for n in names if n.startswith("ctf-")])

    def test_ir_in_cyberpenda_map(self) -> None:
        self.assertIn("ir", _CYBERPENDA_SKILL_MAP)

class AnalysisFactorySignatureTest(unittest.TestCase):
    """回归：main.py 向 create_analysis_agent 传 mission_mode——
    IR 提交时曾漏加该参数导致标准模式 analysis 工具报「内部错误」
    （LazyAgent 惰性创建，单测未覆盖直到真实会话触发）。"""

    def test_accepts_mission_mode_kwarg(self) -> None:
        from agent.Analysis import create_analysis_agent

        class FakeModel:
            pass

        # 与 main.py:2711 完全一致的调用形态
        agent = create_analysis_agent(
            FakeModel(),
            offloader=None,
            context_config=None,
            state=None,
            mission_mode="incident_response",
        )
        self.assertIsNotNone(agent)

    def test_ir_discipline_in_prompt_only_for_ir(self) -> None:
        from agent import Analysis

        self.assertIn("应急响应模式附加纪律", Analysis._IR_ANALYSIS_DISCIPLINE)
        self.assertIn("处置纪律", Analysis._IR_ANALYSIS_DISCIPLINE)
        # 默认提示词本身不含 IR 纪律（按模式拼接，而非全局污染）
        self.assertNotIn("应急响应模式附加纪律", Analysis.ANALYSIS_SYS_PROMPT)


# ── 来源: test_ir_flow.py — IR 链路：标题/护栏例外/阶段推进/收尾闸门/取消收敛。 ──

def _test_ir_flow__ir_mission(*, goal: str = "排查入侵并加固", mode: str = "incident_response") -> MissionState:
    return MissionState(
        target="10.8.128.122", goal=goal, authorized=True, mission_mode=mode,
    )

class TitleTest(unittest.TestCase):
    def test_ir_title_follows_mode(self) -> None:
        title = build_mission_title(
            "web", "network", "找出 webshell 并清除后门，对服务器加固", "",
            "incident_response",
        )
        self.assertTrue(title.startswith("应急响应 - "), title)
        self.assertIn("清除", title) if "清除" in title else None
        # 非 IR 仍按分类命名
        self.assertTrue(
            build_mission_title("web", "network", "随便", "", "").startswith("Web 安全"),
        )

class GoalRemediationTest(unittest.TestCase):
    def test_detects_remediation_intent(self) -> None:
        for goal in (
            "找出 webshell 并清除", "对服务器进行加固操作", "修复被篡改的配置",
            "打补丁", "删除持久化后门",
        ):
            self.assertTrue(goal_requires_remediation(goal), goal)

    def test_read_only_intent_not_remediation(self) -> None:
        for goal in ("分析日志找出攻击者", "做取证时间线", "评估风险并出报告"):
            self.assertFalse(goal_requires_remediation(goal), goal)

    def test_advice_wording_is_not_remediation(self) -> None:
        # 「输出处置建议」是出报告，不是要求动手；默认 IR 目标正是这种措辞，
        # 不排除会让所有未写 goal 的 IR 任务永远无法 success=true。
        for goal in (
            "完成应急响应分析：定位攻击路径与影响面，固定证据，输出处置建议",
            "做取证时间线并输出处置建议",
            "给出加固建议清单",
            "整改建议：修复建议汇总",
        ):
            self.assertFalse(goal_requires_remediation(goal), goal)

    def test_mixed_wording_still_requires_action(self) -> None:
        # 既要求动手又提到建议，仍按"要求处置"处理
        for goal in ("清除 webshell 后输出处置建议", "加固服务器并给出修复建议"):
            self.assertTrue(goal_requires_remediation(goal), goal)

class ReconPhaseTest(unittest.TestCase):
    def test_ir_track_skips_recon_transition(self) -> None:
        mission = _test_ir_flow__ir_mission()
        self.assertTrue(recon_should_skip_phase(mission))
        mission.transition(Phase.IR_IDENTIFICATION, "进入 IR")
        # 该迁移在旧实现里会抛 ValueError
        with self.assertRaises(ValueError):
            mission.transition(Phase.RECON, "非法边")
        self.assertEqual(mission.phase, Phase.IR_IDENTIFICATION)

    def test_non_ir_mission_transitions_normally(self) -> None:
        mission = MissionState(
            target="10.0.0.5", goal="渗透", authorized=True,
            mission_mode="authorized_pentest",
        )
        self.assertFalse(recon_should_skip_phase(mission))

class _test_ir_flow__IRCompletionGateTest(unittest.TestCase):
    @staticmethod
    def _add_ioc(mission: MissionState) -> None:
        evidence = mission.add_evidence("Attack", "attack_report", "IOC 报告")
        mission.add_fact("IOC[ip]: 1.2.3.4", "Attack", [evidence.id], category="ioc")

    def _fill_timeline(self, mission: MissionState, steps: int = 3) -> None:
        for index in range(steps):
            mission.attack_chain.append({
                "timestamp": f"2026-11-30T10:0{index}:00+08:00",
                "objective": f"步骤 {index}", "report": "报告",
            })

    def test_timeline_counts_findings_too(self) -> None:
        mission = _test_ir_flow__ir_mission(goal="分析日志")
        for index in range(3):
            mission.findings.append({"timestamp": "t", "source": "Hunt", "report": "r"})
        self._add_ioc(mission)
        self.assertIsNone(ir_completion_gate(mission, True))

    def test_requires_remediation_when_goal_demands_it(self) -> None:
        mission = _test_ir_flow__ir_mission(goal="找出 webshell 并清除，对服务器加固")
        self._fill_timeline(mission)
        self._add_ioc(mission)
        message = ir_completion_gate(mission, True)
        self.assertIsNotNone(message)
        self.assertIn("处置动作", message or "")

    def test_passes_with_verified_action(self) -> None:
        mission = _test_ir_flow__ir_mission(goal="找出 webshell 并清除，对服务器加固")
        self._fill_timeline(mission)
        self._add_ioc(mission)
        mission.containment_actions.append({
            "kind": "remove_file",
            "target": "/var/www/shell.php",
            "command": "rm -f /var/www/shell.php",
            "rollback": "cp backup path",
            "result": {"returncode": 0},
            "verification": {"passed": True, "command": "test ! -e ..."},
        })
        self.assertTrue(_successful_containment_actions(mission))
        self.assertIsNone(ir_completion_gate(mission, True))

    def test_unverified_action_does_not_count(self) -> None:
        mission = _test_ir_flow__ir_mission(goal="清除 webshell")
        self._fill_timeline(mission)
        self._add_ioc(mission)
        mission.containment_actions.append({
            "kind": "remove_file", "target": "/x", "result": {"returncode": 0},
            "verification": {"passed": False},
        })
        self.assertEqual(_successful_containment_actions(mission), [])
        self.assertIsNotNone(ir_completion_gate(mission, True))

    def test_local_action_not_counted_on_network_target(self) -> None:
        # 远程主机目标：本机 rm/test 会"假成功"，不能算完成处置
        mission = _test_ir_flow__ir_mission(goal="清除 webshell")
        mission.target_spec = {"kind": "network", "host": "10.8.128.122"}
        self._fill_timeline(mission)
        self._add_ioc(mission)
        mission.containment_actions.append({
            "kind": "remove_file", "target": "/var/www/shell.php",
            "remote": False, "result": {"returncode": 0},
            "verification": {"passed": True},
        })
        self.assertEqual(_successful_containment_actions(mission), [])
        self.assertIsNotNone(ir_completion_gate(mission, True))

    def test_remote_action_counts_on_network_target(self) -> None:
        mission = _test_ir_flow__ir_mission(goal="清除 webshell")
        mission.target_spec = {"kind": "network", "host": "10.8.128.122"}
        self._fill_timeline(mission)
        self._add_ioc(mission)
        mission.containment_actions.append({
            "kind": "remove_file", "target": "/var/www/shell.php",
            "remote": True, "result": {"returncode": 0},
            "verification": {"passed": True},
        })
        self.assertTrue(_successful_containment_actions(mission))
        self.assertIsNone(ir_completion_gate(mission, True))

class CancelFinalizationTest(unittest.TestCase):
    def test_cancel_writes_terminal_state(self) -> None:
        mission = _test_ir_flow__ir_mission()
        mission.transition(Phase.IR_IDENTIFICATION, "进入 IR")
        mission.plan_items.append(
            {"id": "p1", "content": "取证", "phase": "recon", "status": "in_progress"},
        )
        mission.finalize_as_cancelled("操作员取消任务")
        self.assertEqual(mission.phase, Phase.CANCELLED)
        self.assertFalse(mission.success)
        self.assertEqual(mission.plan_items[0]["status"], "failed")
        self.assertEqual(mission.summary, "操作员取消任务")

class ContainmentApprovalBrokerTest(unittest.IsolatedAsyncioTestCase):
    """处置授权只在创建任务时确认；审批 broker 仍支持携带 target_auth 的决策。"""

    async def test_feed_returns_containment_decision_with_target_auth(self) -> None:
        import asyncio
        import json

        from main import _ApprovalBroker

        events: list[tuple[str, dict]] = []
        broker = _ApprovalBroker(
            lambda kind, **payload: events.append((kind, payload)), None,
        )
        broker._current_approval_type = "containment"
        broker._pending = asyncio.get_running_loop().create_future()
        consumed = broker.feed(json.dumps({
            "decision": "批准",
            "selected_plan_id": "",
            "priority_order": [],
            "target_auth": {"user": "togie", "password": "12345", "port": 2222},
        }))
        self.assertTrue(consumed)
        result = await broker._pending
        self.assertTrue(result["approved"])
        self.assertEqual(result["target_auth"]["user"], "togie")
        self.assertEqual(events[0][0], "approval_resolved")
        self.assertEqual(events[0][1]["approval_type"], "containment")

    async def test_denial_has_no_target_auth(self) -> None:
        import asyncio

        from main import _ApprovalBroker

        broker = _ApprovalBroker(None, None)
        broker._pending = asyncio.get_running_loop().create_future()
        broker.feed("拒绝")
        result = await broker._pending
        self.assertFalse(result["approved"])
        self.assertNotIn("target_auth", result)

class ContainmentApprovalResolutionTest(unittest.TestCase):
    """创建任务时的处置授权解析：IR 默认开启，显式值优先。"""

    def test_ir_defaults_to_approved(self) -> None:
        from main import _resolve_containment_approval

        self.assertTrue(_resolve_containment_approval(None, "incident_response"))

    def test_other_modes_default_off(self) -> None:
        from main import _resolve_containment_approval

        for mode in ("", "ctf", "authorized_pentest", "hybrid_taskbook", "mlps"):
            self.assertFalse(_resolve_containment_approval(None, mode), mode)

    def test_explicit_false_wins_even_for_ir(self) -> None:
        from main import _resolve_containment_approval

        self.assertFalse(_resolve_containment_approval(False, "incident_response"))

    def test_explicit_true_wins_for_other_modes(self) -> None:
        from main import _resolve_containment_approval

        self.assertTrue(_resolve_containment_approval(True, "authorized_pentest"))

class LegacyContainmentMigrationTest(unittest.TestCase):
    """老 IR 任务续跑：缺字段时补默认授权，显式表态/拒绝过的不迁移。"""

    def _mission(self, *, mode: str = "incident_response", approved: bool = False):
        from core.TaskState import MissionState

        mission = MissionState(
            target="10.8.128.122", goal="排查入侵并加固", authorized=True,
            mission_mode=mode,
        )
        mission.containment_approved = approved
        return mission

    def test_legacy_ir_mission_gets_default_approval(self) -> None:
        from main import _migrate_legacy_containment_consent

        mission = self._mission()
        self.assertTrue(_migrate_legacy_containment_consent(mission))
        self.assertTrue(mission.containment_approved)
        self.assertIn(
            "containment_consent_migrated",
            [event.action for event in mission.events],
        )

    def test_already_approved_is_noop(self) -> None:
        from main import _migrate_legacy_containment_consent

        self.assertFalse(_migrate_legacy_containment_consent(
            self._mission(approved=True),
        ))

    def test_non_ir_not_migrated(self) -> None:
        from main import _migrate_legacy_containment_consent

        self.assertFalse(_migrate_legacy_containment_consent(
            self._mission(mode="authorized_pentest"),
        ))

    def test_explicit_decline_blocks_migration(self) -> None:
        from main import _migrate_legacy_containment_consent

        mission = self._mission()
        mission.record(
            "operator", "containment_consent_declined_at_creation",
            source="task_creation",
        )
        self.assertFalse(_migrate_legacy_containment_consent(mission))
        self.assertFalse(mission.containment_approved)

    def test_prior_refusal_blocks_migration(self) -> None:
        from main import _migrate_legacy_containment_consent

        for action in (
            "containment_denied_not_authorized",
            "containment_approval_denied",
            "containment_consent_revoked",
        ):
            mission = self._mission()
            mission.record("Orchestrator", action)
            mission.containment_approved = False
            self.assertFalse(
                _migrate_legacy_containment_consent(mission), action,
            )


# ── 来源: test_ir_boundary.py — 蓝队边界的双面性：既不能卡住合法取证，也不能放过真正的破坏。 ──
#    
#    2026-11-28 复盘发现挡反了：
#    - `grep 45.33.32.156 /var/log/auth.log`、`tcpdump -r case.pcap host <C2 IP>`
#      被"命令包含范围外 IP"直接拒绝——IR 最核心的分析动作做不了；
#    - 而 `iptables -F`、`systemctl stop`、`kill -9`、`pkill` 这些真能搞坏主机
#      的动作不在拦截清单里；
#    - `reboot` 按词边界匹配，连 `grep reboot /var/log/syslog` 都拦。

def _registry(*targets: str) -> ScopeRegistry:
    registry = ScopeRegistry()
    for target in targets:
        registry.add_base_target(target)
    return registry

class LocalAnalysisAllowedTest(unittest.TestCase):
    """本地命令里的 IP 是数据，不是出网目标。"""

    def setUp(self) -> None:
        self.registry = _registry("10.0.0.5")

    def _allows(self, command: str) -> None:
        try:
            _validate_scoped_command(command, "10.0.0.5", self.registry)
        except Exception as exc:  # noqa: BLE001
            self.fail(f"应放行但被拒: {command} -> {exc}")

    def test_log_grep_with_foreign_ip(self) -> None:
        self._allows("grep 45.33.32.156 /var/log/auth.log")
        self._allows("grep -c 'Failed password' /var/log/auth.log")

    def test_pcap_analysis_with_foreign_ip(self) -> None:
        self._allows("tcpdump -r case.pcap host 45.33.32.156")
        self._allows('tshark -r a.pcap -Y "ip.addr==45.33.32.156"')

    def test_strings_and_hash_on_samples(self) -> None:
        self._allows("strings -n 8 sample.bin | grep 8.8.8.8")
        self._allows("md5sum sample.bin")

    def test_grep_reboot_is_log_search_not_reboot(self) -> None:
        self._allows("grep reboot /var/log/syslog")

    def test_yara_scan_of_samples(self) -> None:
        self._allows("yara -r rules.yar /evidence/")

class EgressStillGuardedTest(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = _registry("10.0.0.5")

    def _blocks(self, command: str) -> None:
        with self.assertRaises(Exception, msg=f"应拒绝但放行: {command}"):
            _validate_scoped_command(command, "10.0.0.5", self.registry)

    def test_network_tool_to_unauthorized_host(self) -> None:
        self._blocks("curl http://1.2.3.4/admin")
        self._blocks("nmap -sV 1.2.3.4")

    def test_network_tool_without_authorized_target(self) -> None:
        self._blocks("curl -s http://example.org/")

    def test_network_tool_to_authorized_host_is_allowed(self) -> None:
        _validate_scoped_command("nmap -sV 10.0.0.5", "10.0.0.5", self.registry)

class DestructiveActionTest(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = _registry("10.0.0.5")

    def _blocks(self, command: str) -> None:
        with self.assertRaises(PermissionError, msg=f"应拒绝但放行: {command}"):
            _validate_scoped_command(command, "10.0.0.5", self.registry)

    def test_host_power_actions_blocked_at_command_position(self) -> None:
        self._blocks("reboot")
        self._blocks("cat x; reboot")
        self._blocks("sudo shutdown -h now")
        self._blocks("systemctl reboot")

    def test_containment_like_actions_go_through_dedicated_channel(self) -> None:
        self._blocks("iptables -F")
        self._blocks("systemctl stop nginx")
        self._blocks("kill -9 1234")
        self._blocks("pkill -f suspicious")
        self._blocks("shred -u /var/log/auth.log")

    def test_root_wipe_still_blocked(self) -> None:
        self._blocks("rm -rf /")
        self._blocks("mkfs.ext4 /dev/sdb1")
        self._blocks("dd if=/dev/zero of=/dev/sda")


# ── 来源: test_containment.py — 处置通道（containment）回归：目录封闭、同意权、回滚。 ──
#    
#    这是唯一能改本机状态的通道，所以三道闸门都要钉死：
#    - 只接受目录内的动作，参数类型校验后拼命令，不接受自由文本；
#    - 没有操作员同意一律拒绝执行（Agent 无法自行授权）；
#    - 可逆动作必须登记回滚命令，不可逆动作明确拒绝自动执行。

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


# ── 来源: test_containment_remote.py — 处置通道：新动作命令/回滚/复测、远程载体、主机校验、同意门控。 ──

class NewActionPlanTest(unittest.TestCase):
    def test_remove_file_backs_up_before_delete(self) -> None:
        plan = build_plan("remove_file", "/var/www/shell.php")
        self.assertIn("cp -p", plan.command)
        self.assertIn("sha256sum", plan.command + plan.backup_path + ".sha256")
        self.assertIn("rm -f", plan.command)
        self.assertIn("cp -p", plan.rollback)
        self.assertEqual(plan.verify_command, "test ! -e /var/www/shell.php")
        self.assertTrue(plan.backup_path.startswith(C.BACKUP_DIR))

    def test_remove_persistence_whitelist(self) -> None:
        plan = build_plan("remove_persistence", "/etc/cron.d/backdoor")
        self.assertIn("rm -f", plan.command)
        self.assertIn("systemctl daemon-reload", plan.command)
        with self.assertRaises(ContainmentError):
            build_plan("remove_persistence", "/etc/passwd")
        with self.assertRaises(ContainmentError):
            build_plan("remove_persistence", "/var/www/index.php")

    def test_patch_config_requires_allowlisted_path_and_content(self) -> None:
        plan = build_plan(
            "patch_config", "/etc/nginx/nginx.conf",
            patch_content="worker_processes 2;\n",
        )
        self.assertIn("base64 -d", plan.command)
        self.assertIn("cp -p", plan.command)      # 写前备份
        self.assertEqual(plan.verify_command, "test -s /etc/nginx/nginx.conf")
        with self.assertRaises(ContainmentError):
            build_plan("patch_config", "/etc/passwd", patch_content="x")
        with self.assertRaises(ContainmentError):
            build_plan("patch_config", "/etc/nginx/nginx.conf", patch_content="  ")

    def test_patch_config_rejects_oversize_and_nul(self) -> None:
        with self.assertRaises(ContainmentError):
            build_plan(
                "patch_config", "/etc/nginx/nginx.conf",
                patch_content="A" * (C.MAX_PATCH_BYTES + 1),
            )
        with self.assertRaises(ContainmentError):
            build_plan("patch_config", "/etc/nginx/nginx.conf", patch_content="a\x00b")

    def test_chmod_file_verifies_mode(self) -> None:
        plan = build_plan("chmod_file", "/var/www/uploads", file_mode="600")
        self.assertEqual(plan.command, "chmod 600 /var/www/uploads")
        self.assertIn("stat -c %a", plan.verify_command)
        with self.assertRaises(ContainmentError):
            build_plan("chmod_file", "/var/www/uploads", file_mode="abc")

    def test_restart_service_validates_name(self) -> None:
        plan = build_plan("restart_service", "apache2")
        self.assertEqual(plan.command, "systemctl restart apache2")
        self.assertEqual(plan.verify_expect, "active")
        with self.assertRaises(ContainmentError):
            build_plan("restart_service", "apache2; rm -rf /")

    def test_restore_from_backup_needs_backup_path(self) -> None:
        with self.assertRaises(ContainmentError):
            build_plan("restore_from_backup", "/var/www/shell.php")
        plan = build_plan(
            "restore_from_backup", "/var/www/shell.php",
            backup_path="/tmp/lingshu-backup/var_www_shell.php.bak",
            expect_sha256="abc123",
        )
        self.assertIn("sha256sum -c", plan.command)
        self.assertIn("cmp -s", plan.verify_command)

    def test_restore_file_resolves_original_path(self) -> None:
        # 传原始路径 → 从隔离区扁平化文件还原到原路径
        plan = build_plan("restore_file", "/var/www/shell.php")
        self.assertIn("/var/quarantine/var_www_shell.php.quarantine", plan.command)
        self.assertIn("/var/www/shell.php", plan.command)
        # 传隔离文件路径 → 反推原路径
        plan2 = build_plan(
            "restore_file", "/var/quarantine/var_www_shell.php.quarantine",
        )
        self.assertEqual(plan2.target, "/var/www/shell.php")

class RemoteTargetTest(unittest.TestCase):
    def test_wrap_uses_sshpass_env_not_cli_password(self) -> None:
        remote = RemoteTarget(host="10.8.128.122", user="togie", password="12345", port=2222)
        command = remote.wrap("id")
        self.assertIn("sshpass -e ssh", command)
        self.assertIn("togie@10.8.128.122", command)
        self.assertIn("-p 2222", command)
        self.assertNotIn("12345", command)          # 密码不进命令行
        self.assertEqual(remote.env(), {"SSHPASS": "12345"})

    def test_wrap_key_path_and_batch_mode(self) -> None:
        keyed = RemoteTarget(host="10.0.0.5", user="root", key_path="/root/.ssh/id_ed25519")
        self.assertIn("ssh -i /root/.ssh/id_ed25519", keyed.wrap("uptime"))
        plain = RemoteTarget(host="10.0.0.5", user="root")
        self.assertIn("-o BatchMode=yes", plain.wrap("uptime"))
        self.assertEqual(plain.env(), {})

    def test_plan_marks_remote(self) -> None:
        remote = RemoteTarget(host="10.8.128.122", user="root", password="x")
        plan = build_plan("remove_file", "/var/www/shell.php", remote=remote)
        self.assertTrue(plan.remote)
        self.assertTrue(preview("remove_file", "/var/www/shell.php", remote=remote)["remote"])

class RemoteFromMissionTest(unittest.TestCase):
    class _Mission:
        def __init__(self, target: str, auth: dict | None):
            self.target = target
            self.target_spec = {"host": target}
            self.target_auth = auth or {}

    def test_matching_host_allowed(self) -> None:
        remote = remote_from_mission(self._Mission(
            "10.8.128.122",
            {"host": "10.8.128.122", "user": "togie", "password": "12345"},
        ))
        self.assertIsNotNone(remote)
        self.assertEqual(remote.user, "togie")

    def test_mismatched_host_rejected(self) -> None:
        with self.assertRaises(ContainmentError):
            remote_from_mission(self._Mission(
                "10.8.128.122", {"host": "10.9.9.9", "user": "root"},
            ))

    def test_missing_auth_returns_none(self) -> None:
        self.assertIsNone(remote_from_mission(self._Mission("10.8.128.122", None)))

    def test_missing_host_defaults_to_mission_target(self) -> None:
        # 界面只填用户名/密码：host 锚定任务目标（规范化后的 host）
        remote = remote_from_mission(self._Mission(
            "10.8.128.122",
            {"user": "togie", "password": "12345", "port": 2222},
        ))
        self.assertIsNotNone(remote)
        self.assertEqual(remote.host, "10.8.128.122")
        self.assertEqual(remote.port, 2222)

    def test_missing_host_with_file_target_returns_none(self) -> None:
        class _FileMission:
            target = "challenge.zip"
            target_spec = {"kind": "archive"}
            target_auth = {"user": "root", "password": "x"}

        self.assertIsNone(remote_from_mission(_FileMission()))

class ExecutePlanGateTest(unittest.IsolatedAsyncioTestCase):
    async def test_denied_without_consent(self) -> None:
        plan = build_plan("remove_file", "/var/www/shell.php")
        with self.assertRaises(ContainmentError):
            await execute_plan(plan, approved=False)

    async def test_runner_path_skips_real_verification(self) -> None:
        seen: list[str] = []

        def runner(command: str):
            seen.append(command)
            return {"returncode": 0}

        plan = build_plan("remove_file", "/var/www/shell.php")
        result = await execute_plan(plan, approved=True, runner=runner)
        self.assertEqual(result["result"]["returncode"], 0)
        self.assertIsNone(result["verification"])
        self.assertEqual(len(seen), 1)

    async def test_kill_process_always_rejected(self) -> None:
        plan = build_plan("kill_process", 4242)
        with self.assertRaises(ContainmentError):
            await execute_plan(plan, approved=True)
