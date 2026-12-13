"""标准模式工作流改造（合并自 4 个历史测试文件）。

本文件由分批测试整合生成：各组用例保持原样，仅合并 import 与顶层命名，
重名符号以 `<来源模块>__<原名>` 前缀区分。
"""
from __future__ import annotations

from Tools.KnowledgeBase import build_retrieval_request
from Tools.ScopeRegistry import ScopeRegistry
from Tools.WebShot import create_web_screenshot_tool
from Tools.target import normalize_target
from agent.Orchestrator import (
    _REPORT_RETURN_LIMIT,
    _bounded_report,
    create_orchestrator_agent,
)
from agent.Orchestrator import _EXPLOITATION_KEYWORDS, _POST_EXPLOITATION_TRIGGERS
from agent.Orchestrator import create_orchestrator_agent
from agent.context import SUMMARY_SCHEMA, SUMMARY_TEMPLATE
from agent.prompt_loader import load_prompt
from core.TaskState import MissionState, MissionStore, Phase
from core.session_events import message_operation
from datetime import datetime, timedelta
from main import _TEXTUAL_TOOL_CALL_RE, _attempt_started_at_stale
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from unittest.mock import patch
import ast
import asyncio
import re
import tempfile
import unittest


# ── 来源: test_standard_workflow_audit.py — 标准模式工作流审计修复（498e11b4/06549049 复盘）回归测试。 ──
#    
#    覆盖六项修复：
#    F1 工具面契约——标准模式注册 view_evidence；workspace_root 提供时注册
#       workspace_read（AgentScope offload 的 tool_result-*.txt 从此可读回）；
#    F2 截断对齐——_bounded_report 3000 上限 + 尾注指路 view_evidence；
#    F3 阶段活锁——后台侦察运行时 Attack 拒绝文案给 check_experts 指引，
#       dispatch_recon(background=true) 文案不再误导"可推进 Attack"；
#    F4 文本化 tool_call 检测——_TEXTUAL_TOOL_CALL_RE 命中真实泄漏样本；
#    F5 stale running attempt——超过 30 分钟或不可解析的 started_at 判定为陈旧；
#    F6 tool_result_summary 事件——session_events 落库映射（role=system）。

def _chunk_text(chunk) -> str:
    content = getattr(chunk, "content", chunk)
    if isinstance(content, str):
        return content
    return "".join(getattr(b, "text", str(b)) for b in content)

def _expert(name: str) -> SimpleNamespace:
    return SimpleNamespace(name=name)

def _fetch_tool(agent, name: str):
    try:
        return asyncio.run(agent.toolkit.get_tool(name))
    except Exception:
        return None

def _mission(mode: str = "authorized_pentest") -> MissionState:
    mission = MissionState(
        target="10.10.10.5", goal="对授权目标完成渗透测试评估", authorized=True,
    )
    mission.mission_mode = mode
    mission.transition(Phase.RECON, "test")
    mission.transition(Phase.ANALYSIS, "test")
    return mission

class ToolSurfaceContractTest(unittest.TestCase):
    """F1：标准模式工具面包含证据检索与工作区文件读取。"""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = MissionStore(Path(self.temp.name) / "mission.json")
        self.mission = _mission()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _build(self, workspace_root: str | None):
        return create_orchestrator_agent(
            model=SimpleNamespace(),
            recon_agent=_expert("Ethan - 网络侦察专家"),
            attack_agent=_expert("Mike - Web 渗透专家"),
            reserve_agent=_expert("Ryan - 逆向程序专家"),
            mission=self.mission,
            store=self.store,
            max_iters=5,
            workspace_root=workspace_root,
        )

    def test_view_evidence_registered_in_standard_mode(self) -> None:
        agent = self._build(workspace_root=None)
        self.assertIsNotNone(_fetch_tool(agent, "view_evidence"))

    def test_workspace_read_registered_with_root(self) -> None:
        agent = self._build(workspace_root=self.temp.name)
        self.assertIsNotNone(_fetch_tool(agent, "workspace_read"))
        self.assertIsNotNone(_fetch_tool(agent, "workspace_glob"))
        self.assertIsNotNone(_fetch_tool(agent, "workspace_grep"))

    def test_workspace_read_reads_offloaded_tool_result(self) -> None:
        # 模拟 AgentScope offload：sessions/<sid>-orchestrator/tool_result-*.txt
        ws = Path(self.temp.name)
        offload_dir = ws / "sessions" / "498e-orchestrator"
        offload_dir.mkdir(parents=True)
        (offload_dir / "tool_result-call_x.txt").write_text(
            " leaked evidence tail", encoding="utf-8",
        )
        agent = self._build(workspace_root=str(ws))
        tool = _fetch_tool(agent, "workspace_read")
        result = asyncio.run(tool.call(
            path="sessions/498e-orchestrator/tool_result-call_x.txt", max_bytes=1000,
        ))
        self.assertIn("leaked evidence tail", _chunk_text(result))

    def test_workspace_read_rejects_escape(self) -> None:
        agent = self._build(workspace_root=self.temp.name)
        tool = _fetch_tool(agent, "workspace_read")
        with self.assertRaises(Exception):
            asyncio.run(tool.call(path="/etc/passwd"))

class BoundedReportTest(unittest.TestCase):
    """F2：截断上限与尾注指路。"""

    def test_limit_is_3000(self) -> None:
        self.assertEqual(_REPORT_RETURN_LIMIT, 3000)

    def test_tail_points_to_view_evidence(self) -> None:
        result = _bounded_report("x" * (_REPORT_RETURN_LIMIT + 100))
        self.assertIn("view_evidence", result)
        self.assertNotIn("view_mission_state", result)

class PhaseGateGuidanceTest(unittest.TestCase):
    """F3：后台侦察运行时 Attack 拒绝给指引；后台文案不再误导。"""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = MissionStore(Path(self.temp.name) / "mission.json")
        self.mission = _mission()
        self.mission.transition(Phase.RECON, "back to recon")
        self.orchestrator = create_orchestrator_agent(
            model=SimpleNamespace(),
            recon_agent=_expert("Ethan - 网络侦察专家"),
            attack_agent=_expert("Mike - Web 渗透专家"),
            reserve_agent=_expert("Ryan - 逆向程序专家"),
            mission=self.mission,
            store=self.store,
            max_iters=5,
        )
        self.bg = self.orchestrator._lingshu_bg

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_attack_rejected_with_guidance_while_bg_recon_busy(self) -> None:
        self.bg["busy_roles"].add("recon")
        attack = asyncio.run(self.orchestrator.toolkit.get_tool("dispatch_attack"))
        result = _chunk_text(asyncio.run(attack.call(
            target_info="x", objective="漏洞验证",
        )))
        self.assertIn("check_experts", result)
        self.assertIn("后台侦察仍在执行", result)

    def test_plain_recon_phase_rejection_unchanged(self) -> None:
        attack = asyncio.run(self.orchestrator.toolkit.get_tool("dispatch_attack"))
        result = _chunk_text(asyncio.run(attack.call(
            target_info="x", objective="漏洞验证",
        )))
        self.assertIn("不允许派遣 Attack", result)
        self.assertNotIn("后台侦察仍在执行", result)

    def test_bg_recon_text_warns_about_attack_gate(self) -> None:
        recon = asyncio.run(self.orchestrator.toolkit.get_tool("dispatch_recon"))

        async def run() -> str:
            released = asyncio.Event()

            async def slow_expert(*args, **kwargs):
                await released.wait()
                return "报告"

            with patch(
                "agent.Orchestrator.run_expert_reply_with_continuation",
                new=slow_expert,
            ):
                text = _chunk_text(await recon.call(focus="A", background=True))
                released.set()
                check = await self.orchestrator.toolkit.get_tool("check_experts")
                await check.call(wait=True, timeout=5)
            return text

        text = asyncio.run(run())
        self.assertIn("Attack 受阶段", text)
        self.assertNotIn("（如 Attack", text)

class TextualToolCallDetectionTest(unittest.TestCase):
    """F4：文本化工具调用正则命中真实泄漏样本。"""

    REAL_LEAK = (
        "Let me read the truncated session file.\n"
        "<tool_call>\n<function=Read>\n<parameter=file_path>\n"
        "/home/kali/.../tool_result-call_1c6f58137f554a078a5fce7c.txt\n"
        "</parameter>\n</function>\n</tool_call>"
    )

    def test_matches_real_leak_sample(self) -> None:
        self.assertTrue(_TEXTUAL_TOOL_CALL_RE.search(self.REAL_LEAK))

    def test_matches_function_open_tag_only(self) -> None:
        self.assertTrue(_TEXTUAL_TOOL_CALL_RE.search("<function=query_file>"))

    def test_normal_text_not_matched(self) -> None:
        self.assertIsNone(_TEXTUAL_TOOL_CALL_RE.search(
            "侦察报告已读取，准备派遣 Attack 专家进行验证。",
        ))

class StaleAttemptTest(unittest.TestCase):
    """F5：陈旧 running attempt 判定。"""

    def test_recent_attempt_not_stale(self) -> None:
        recent = datetime.now().isoformat()
        self.assertFalse(_attempt_started_at_stale(recent))

    def test_old_attempt_stale(self) -> None:
        old = (datetime.now() - timedelta(minutes=31)).isoformat()
        self.assertTrue(_attempt_started_at_stale(old))

    def test_unparseable_timestamp_stale(self) -> None:
        self.assertTrue(_attempt_started_at_stale("not-a-timestamp"))
        self.assertTrue(_attempt_started_at_stale(""))

class ToolResultSummaryEventTest(unittest.TestCase):
    """F6：tool_result_summary 落库映射（role=system）。"""

    def test_persisted_as_system_message(self) -> None:
        op = message_operation(
            "sess-1", "tool_result_summary",
            {"tool": "dispatch_attack", "action_id": "a1", "tail": "rc=0"},
        )
        self.assertIsNotNone(op)
        self.assertEqual(op["role"], "system")
        self.assertEqual(op["event_type"], "tool_result_summary")
        self.assertIn("rc=0", op["content"])

    def test_event_type_in_persist_whitelist(self) -> None:
        from core.session_events import PERSIST_EVENT_TYPES
        self.assertIn("tool_result_summary", PERSIST_EVENT_TYPES)


# ── 来源: test_pentest_standard_mode.py — 标准模式渗透化改造测试。 ──
#    
#    覆盖：
#    - 默认目标按 运行模式×任务模式 推导（fast/ctf 维持"获取 Flag"现状）
#    - _mission_mode 空 goal 回归（网络目标 → authorized_pentest）
#    - CLI --goal 默认值不再硬编码"获取 Flag"
#    - 后渗透触发词/利用关键词表包含渗透术语
#    - 提示词渗透主线与 CTF 表述中性化
#    - webshot 截图工具的安全校验（scheme/userinfo/授权范围/浏览器缺失）
#    
#    页面截图产物与拒绝路径均不需要真实浏览器（校验先于子进程启动）。

class DefaultGoalDerivationTest(unittest.TestCase):
    """空目标时按 运行模式×任务模式 推导默认目标。"""

    def test_fast_mode_keeps_flag_goal(self):
        from main import _default_goal_for
        self.assertEqual(_default_goal_for("fast", "authorized_pentest"), "获取 Flag")
        self.assertEqual(_default_goal_for("fast", "ctf"), "获取 Flag")
        self.assertEqual(_default_goal_for("fast", "hybrid_taskbook"), "获取 Flag")
        # 2026-10-29 IR 能力建设：fast+IR 以应急研判为目标（IR 语义无 Flag）
        self.assertIn("应急响应", _default_goal_for("fast", "incident_response"))

    def test_standard_ctf_keeps_flag_goal(self):
        from main import _default_goal_for
        self.assertEqual(_default_goal_for("standard", "ctf"), "获取 Flag")

    def test_standard_pentest_gets_assessment_goal(self):
        from main import _default_goal_for
        for mode in ("authorized_pentest", "hybrid_taskbook"):
            goal = _default_goal_for("standard", mode)
            self.assertIn("渗透测试评估", goal)
            self.assertIn("验证安全漏洞", goal)

    def test_standard_incident_gets_ir_goal(self):
        from main import _default_goal_for
        goal = _default_goal_for("standard", "incident_response")
        self.assertIn("应急响应", goal)

class MissionModeRegressionTest(unittest.TestCase):
    """_mission_mode 对空 goal 的判定回归（网络目标即 authorized_pentest）。"""

    def test_network_target_empty_goal_is_pentest(self):
        from main import _mission_mode
        spec = normalize_target("10.10.10.5")
        self.assertEqual(spec.kind, "network")
        self.assertEqual(_mission_mode(spec, ""), "authorized_pentest")

    def test_ctf_keyword_wins_over_network_kind(self):
        from main import _mission_mode
        spec = normalize_target("10.10.10.5")
        self.assertEqual(_mission_mode(spec, "nssctf 夺旗"), "ctf")

    def test_incident_keyword(self):
        from main import _mission_mode
        spec = normalize_target("10.10.10.5")
        self.assertEqual(_mission_mode(spec, "应急响应 日志分析"), "incident_response")

    def test_file_target_with_pentest_goal_is_hybrid(self):
        from main import _mission_mode
        with tempfile.NamedTemporaryFile(suffix=".txt") as tmp:
            spec = normalize_target(tmp.name)
            self.assertNotEqual(spec.kind, "network")
            self.assertEqual(
                _mission_mode(spec, "按任务书执行渗透测试"), "hybrid_taskbook",
            )

class CliParserGoalDefaultTest(unittest.TestCase):
    def test_goal_default_is_empty_for_derivation(self):
        from main import build_parser
        args = build_parser().parse_args(["-t", "10.10.10.5"])
        self.assertEqual(args.goal, "")
        self.assertEqual(args.mode, "standard")

class PostExploitationSemanticsTest(unittest.TestCase):
    def test_exploitation_keywords_cover_post_exploitation(self):
        for word in ("后渗透", "横向", "提权", "flag"):
            self.assertIn(word, _EXPLOITATION_KEYWORDS)

    def test_post_exploitation_triggers_cover_pentest_terms(self):
        for word in ("后渗透", "横向", "提权"):
            self.assertIn(word, _POST_EXPLOITATION_TRIGGERS)

class PromptPentestSemanticsTest(unittest.TestCase):
    def test_orchestrator_prompt_has_pentest_mainline(self):
        prompt = load_prompt("ORCHESTRATOR")
        self.assertIn("后渗透评估", prompt)
        self.assertIn("不以获取 Flag 为唯一标准", prompt)

    def test_brain_prompt_neutralized_category_wording(self):
        prompt = load_prompt("BRAIN")
        self.assertNotIn("题型判断规则", prompt)
        self.assertIn("攻击面", prompt)
        self.assertIn("后渗透评估", prompt)

    def test_triage_persona_no_ctf_title(self):
        self.assertNotIn("CTF 文件分析专家", load_prompt("ARTIFACT_TRIAGE"))

    def test_attack_prompt_mentions_webshot_evidence(self):
        prompt = load_prompt("ATTACK")
        self.assertIn("webshot", prompt)
        self.assertIn("漏洞证明", prompt)

class WebShotValidationTest(unittest.TestCase):
    """webshot 校验路径：均先于浏览器子进程启动，无需真实 chromium。"""

    def _make_tool(self, registry: ScopeRegistry | None = None):
        tmp = Path(tempfile.mkdtemp(prefix="webshot-test-"))
        tool = create_web_screenshot_tool(
            registry, workspace_root=tmp, workdir=tmp,
            browser_path="/nonexistent-browser",  # 校验先行，不会真的执行
        )
        return getattr(tool, "func", None) or getattr(tool, "_func")

    def test_reject_non_http_scheme(self):
        webshot = self._make_tool()
        result = asyncio.run(webshot("file:///etc/passwd"))
        self.assertTrue(result.startswith("[拒绝]"), result)
        self.assertIn("http/https", result)

    def test_reject_userinfo_url(self):
        webshot = self._make_tool()
        result = asyncio.run(webshot("http://user:pass@127.0.0.1/"))
        self.assertTrue(result.startswith("[拒绝]"), result)
        self.assertIn("userinfo", result)

    def test_reject_out_of_scope_target(self):
        registry = ScopeRegistry()
        registry.add_base_target("10.10.10.5")
        webshot = self._make_tool(registry)
        result = asyncio.run(webshot("http://203.0.113.7/"))
        self.assertTrue(result.startswith("[拒绝]"), result)
        self.assertIn("不在授权范围内", result)

    def test_unavailable_without_browser(self):
        with patch("Tools.WebShot.resolve_headless_browser", return_value=None):
            tmp = Path(tempfile.mkdtemp(prefix="webshot-test-"))
            tool = create_web_screenshot_tool(None, workspace_root=tmp, workdir=tmp)
            webshot = getattr(tool, "func", None) or getattr(tool, "_func")
            result = asyncio.run(webshot("http://127.0.0.1/"))
        self.assertTrue(result.startswith("[不可用]"), result)


# ── 来源: test_workflow_optimizations.py — 第一批标准模式优化（O1-O6）回归测试。 ──
#    
#    O1 题型切换后 LazyAgent 未物化时差量注入走全量档案（防新专家失忆）
#    O2 check_experts 多份报告按份数动态切片（总量不超框架 tool_result_limit）
#    O3 view_evidence 默认 limit=4、总预算切片、关键词命中窗口
#    O4 PoC 验证按 host 分桶并行（同 host 串行、全局 120s 预算）
#    O5 续跑轮/空回复补轮迭代预算收紧
#    O6 RAG cache_key 去逐轮 focus、仅保留 CVE 技术实体

def _test_workflow_optimizations__chunk_text(chunk) -> str:
    content = getattr(chunk, "content", chunk)
    if isinstance(content, str):
        return content
    return "".join(getattr(b, "text", str(b)) for b in content)

def _test_workflow_optimizations__mission() -> MissionState:
    mission = MissionState(
        target="10.10.10.5", goal="对授权目标完成渗透测试评估", authorized=True,
    )
    mission.transition(Phase.RECON, "t")
    mission.transition(Phase.ANALYSIS, "t")
    return mission

def _lazy_attack(name: str):
    """模拟 LazyAgent：loaded 属性在物化前为 False。"""
    return SimpleNamespace(name=name, loaded=False)

class FreshAgentArchiveTest(unittest.TestCase):
    """O1：未物化（首次派遣/题型切换重建）的 Attack 走全量档案。"""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = MissionStore(Path(self.temp.name) / "m.json")
        self.mission = _test_workflow_optimizations__mission()
        self.mission.exploitation_approved = True
        seed = self.mission.add_evidence("recon", "recon_report", "种子证据")
        for i in range(10):
            self.mission.add_fact(f"事实 {i}：端口 {1000+i} 开放", "recon", [seed.id])

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_first_dispatch_gets_full_archive(self) -> None:
        captured = {}

        async def fake_reply(agent, msg, **kwargs):
            captured["content"] = msg.content
            return "Attack 报告：验证完成"

        agent = create_orchestrator_agent(
            model=SimpleNamespace(),
            recon_agent=SimpleNamespace(name="Ethan"),
            attack_agent=_lazy_attack("Mike"),
            reserve_agent=SimpleNamespace(name="Ryan"),
            mission=self.mission, store=self.store, max_iters=5,
        )
        attack = asyncio.run(agent.toolkit.get_tool("dispatch_attack"))
        with patch(
            "agent.Orchestrator.run_expert_reply_with_continuation",
            new=fake_reply,
        ):
            result = _test_workflow_optimizations__chunk_text(asyncio.run(attack.call(
                target_info="x", objective="漏洞验证",
            )))
        self.assertIn("Attack 报告", result)
        content = _test_workflow_optimizations__chunk_text(type("M", (), {"content": captured["content"]})())
        # 全量档案：≥10 条事实可见且标注"任务档案"
        self.assertIn("任务档案", content)
        self.assertIn("事实 9", content)
        actions = [str(getattr(e, "action", "")) for e in self.mission.events]
        self.assertIn("attack_fresh_agent_archive", actions)

class CheckExpertsSlicingTest(unittest.TestCase):
    """O2：两份报告一次收取时每份切片 ≤1400，总量不超框架限值。"""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = MissionStore(Path(self.temp.name) / "m.json")
        self.mission = _test_workflow_optimizations__mission()
        self.orchestrator = create_orchestrator_agent(
            model=SimpleNamespace(),
            recon_agent=SimpleNamespace(name="Ethan"),
            attack_agent=SimpleNamespace(name="Mike"),
            reserve_agent=SimpleNamespace(name="Ryan"),
            mission=self.mission, store=self.store, max_iters=5,
        )
        self.bg = self.orchestrator._lingshu_bg

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_two_reports_sliced_to_budget(self) -> None:
        self.bg["ready"] = [
            {"role": "recon", "objective": "A", "report": "R" * 3000},
            {"role": "reverse", "objective": "B", "report": "V" * 3000},
        ]
        check = asyncio.run(self.orchestrator.toolkit.get_tool("check_experts"))
        result = _test_workflow_optimizations__chunk_text(asyncio.run(check.call(wait=False)))
        self.assertIn("已收取 2 份报告", result)
        # 每份 3000 → 1400；两份主体 ≤ 2800 + 头部说明，总量安全
        self.assertLessEqual(result.count("R") + result.count("V"), 2900)
        self.assertIn("view_evidence", result)

    def test_single_report_keeps_3000(self) -> None:
        self.bg["ready"] = [
            {"role": "recon", "objective": "A", "report": "R" * 2900},
        ]
        check = asyncio.run(self.orchestrator.toolkit.get_tool("check_experts"))
        result = _test_workflow_optimizations__chunk_text(asyncio.run(check.call(wait=False)))
        self.assertGreaterEqual(result.count("R"), 2900)

class ViewEvidenceBudgetTest(unittest.TestCase):
    """O3：总预算切片与关键词命中窗口。"""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = MissionStore(Path(self.temp.name) / "m.json")
        self.mission = _test_workflow_optimizations__mission()
        self.orchestrator = create_orchestrator_agent(
            model=SimpleNamespace(),
            recon_agent=SimpleNamespace(name="Ethan"),
            attack_agent=SimpleNamespace(name="Mike"),
            reserve_agent=SimpleNamespace(name="Ryan"),
            mission=self.mission, store=self.store, max_iters=5,
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _tool(self):
        return asyncio.run(self.orchestrator.toolkit.get_tool("view_evidence"))

    def test_default_budget_within_limit(self) -> None:
        for i in range(6):
            self.mission.add_evidence("recon", "recon_report", f"E{i}：" + "长" * 4000)
        result = _test_workflow_optimizations__chunk_text(asyncio.run(self._tool().call()))
        # 4 条 × 700 字 + 头部 ≈ 3000，不会逼近框架 2400 est-token 限值
        self.assertLessEqual(len(result), 3600)
        self.assertIn("每条 ≤700", result)

    def test_keyword_returns_hit_window_not_head(self) -> None:
        body = "头部填充。" * 300 + "关键证据：SQL注入点位于/login。" + "尾部。" * 100
        self.mission.add_evidence("recon", "recon_report", body)
        result = _test_workflow_optimizations__chunk_text(asyncio.run(self._tool().call(keyword="SQL注入")))
        self.assertIn("SQL注入", result)
        self.assertIn("命中窗口", result)  # 说明文案出现即走窗口分支

class VerifyBucketingTest(unittest.TestCase):
    """O4：不同 host 的 PoC 并行执行（同 host 串行由实现保证）。"""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = MissionStore(Path(self.temp.name) / "m.json")
        self.mission = _test_workflow_optimizations__mission()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _setup_evidence(self, hosts: list[str]) -> None:
        for host in hosts:
            ev = self.mission.add_evidence(
                "attack", "attack_report", f"报告 {host}", confidence=0.9,
            )
            ev.verification = {
                "status": "unverified",
                "replay_command": f"curl http://{host}/poc",
                "expected_lines": ["ok"],
            }

    def test_parallel_across_hosts(self) -> None:
        self._setup_evidence(["10.0.0.1", "10.0.0.2", "10.0.0.3"])
        concurrent_peak = {"n": 0, "max": 0}

        async def fake_runner(command: str) -> dict:
            concurrent_peak["n"] += 1
            concurrent_peak["max"] = max(concurrent_peak["max"], concurrent_peak["n"])
            await asyncio.sleep(0.15)
            concurrent_peak["n"] -= 1
            return {"returncode": 0, "stdout": "ok", "stderr": "", "timed_out": False, "error": None}

        async def run() -> str:
            # complete_mission 内部调用 _verify_findings；直接构造后调用私有函数
            agent = create_orchestrator_agent(
                model=SimpleNamespace(),
                recon_agent=SimpleNamespace(name="Ethan"),
                attack_agent=SimpleNamespace(name="Mike"),
                reserve_agent=SimpleNamespace(name="Ryan"),
                mission=self.mission, store=self.store, max_iters=5,
                verification_runner=fake_runner,
            )
            complete = await agent.toolkit.get_tool("complete_mission")
            return _test_workflow_optimizations__chunk_text(await complete.call(success=True, summary="测试收尾"))

        with patch(
            "agent.Orchestrator.save_mission",
        ), patch("agent.Orchestrator.extract_lessons", return_value=[]):
            asyncio.run(run())
        # 三个不同 host 并发：峰值 >1 证明并行
        self.assertGreater(concurrent_peak["max"], 1)
        # 验证结论写入 mission.summary（complete_mission 返回值不含统计）
        self.assertIn("verified=3", str(self.mission.summary))

class ContinuationCapTest(unittest.TestCase):
    """O5：空回复补轮临时收紧 react_config.max_iters=3 并恢复。"""

    def test_empty_reply_continuation_caps_budget(self) -> None:
        from Tools.tooling import run_expert_reply_with_continuation

        agent = SimpleNamespace(react_config=SimpleNamespace(max_iters=30))
        calls = []

        async def fake_reply(a, msg, prefix="", on_event=None, **kw):
            calls.append(getattr(a.react_config, "max_iters", None))
            return SimpleNamespace(get_text_content=lambda: "")

        with patch(
            "Tools.tooling.run_interruptible_agent_reply", new=fake_reply,
        ), patch(
            "Tools.tooling._extract_last_substantive_assistant_text",
            return_value=None,
        ):
            result = asyncio.run(run_expert_reply_with_continuation(
                agent, SimpleNamespace(), label="T",
            ))
        self.assertEqual(result, "")
        self.assertEqual(calls, [30, 3])   # 首轮全预算 → 补轮被 cap
        self.assertEqual(agent.react_config.max_iters, 30)  # 已恢复

class RagCacheKeyTest(unittest.TestCase):
    """O6：focus 全文不进指纹，CVE 变化才换批。"""

    def _request(self, focus: str):
        mission = SimpleNamespace(
            goal="渗透测试",
            phase="analysis",
            category_decision={"primary": "web", "secondary": [], "confidence": 0.9},
            facts=["f1"], hypotheses=[], knowledge_context=None,
        )
        return build_retrieval_request(mission, consumer="Attack", focus=focus)

    def test_same_cve_different_wording_same_key(self) -> None:
        a = self._request("验证 CVE-2021-41773 路径穿越，目标 /uploads")
        b = self._request("本轮换种表述再验证一次 CVE-2021-41773")
        self.assertEqual(a["cache_key"], b["cache_key"])

    def test_different_cve_different_key(self) -> None:
        a = self._request("验证 CVE-2021-41773")
        b = self._request("验证 CVE-2022-22965")
        self.assertNotEqual(a["cache_key"], b["cache_key"])


# ── 来源: test_workflow_optimizations_batch2.py — 第二批标准模式优化（O7-O13）回归测试。 ──
#    
#    O7 resume 且已有计划时跳过 Brain 重规划（保住 plan_items 进度、防阶段回退）
#    O8 findings/attack_chain 摘要化、asset_updated 仅实质变化、未接受翻盘轻量历史
#    O9 context_layers 的 task 截断 1500
#    O10 Analysis 共享锁传入 Attack/Reserve 装配
#    O11 nudge/final_continuation 触发剔除纯 pending 残留（源码契约）
#    O12 pending hint 预算 3 次 + 耗尽代收（源码契约）
#    O13 SUMMARY_SCHEMA 增 key_runtime_state、plan_items/flag_submission 类型放宽、
#        模板与 required 一一对应、分诊集合同步

ROOT = Path(__file__).resolve().parent.parent

class ResumeSkipPlanningTest(unittest.TestCase):
    """O7：主循环分叉含 resume 短路分支。"""

    def test_elif_guard_exists(self) -> None:
        src = (ROOT / "main.py").read_text(encoding="utf-8")
        self.assertIn(
            "elif resume and mission_runtime.mission.plan_items"
            " and mission_runtime.mission.phase != Phase.PLANNING:",
            src,
        )
        self.assertIn("brain_planning_skipped_on_resume", src)

class TaskStateSlimTest(unittest.TestCase):
    """O8：mission JSON 数据瘦身。"""

    def _mission(self) -> MissionState:
        m = MissionState(target="1.2.3.4", goal="g", authorized=True)
        m.transition(Phase.RECON, "t")
        m.transition(Phase.ANALYSIS, "t")
        return m

    def test_finding_truncated_to_2000(self) -> None:
        m = self._mission()
        m.add_finding("Recon", "x" * 5000)
        self.assertEqual(len(m.findings[-1]["report"]), 2000)

    def test_attack_step_truncated_to_800(self) -> None:
        m = self._mission()
        m.add_attack_step("目标", "y" * 3000)
        self.assertEqual(len(m.attack_chain[-1]["report"]), 800)

    def test_asset_updated_only_on_change(self) -> None:
        m = self._mission()
        m.add_asset(host="10.0.0.1", port=80, service="nginx", evidence_ids=[])
        before = len([e for e in m.events if getattr(e, "action", "") == "asset_updated"])
        # 纯 last_seen 刷新（无任何实质变化）不再记审计
        m.add_asset(host="10.0.0.1", port=80, service="nginx", evidence_ids=[])
        after = len([e for e in m.events if getattr(e, "action", "") == "asset_updated"])
        self.assertEqual(before, after)
        # service 变化 → 记审计
        m.add_asset(host="10.0.0.1", port=80, service="apache", evidence_ids=[])
        final = len([e for e in m.events if getattr(e, "action", "") == "asset_updated"])
        self.assertEqual(final, before + 1)

    def test_context_layers_task_truncated(self) -> None:
        m = MissionState(target="1.2.3.4", goal="长" * 5000, authorized=True)
        m.transition(Phase.RECON, "t")
        layers = m.context_layers(limit=2)
        self.assertLessEqual(len(layers["core_state"]["task"]), 1500)

class SummarySchemaTest(unittest.TestCase):
    """O13：压缩 Schema 契约。"""

    def test_required_and_template_aligned(self) -> None:
        required = set(SUMMARY_SCHEMA["required"])
        placeholders = set(re.findall(r"\{(\w+)\}", SUMMARY_TEMPLATE))
        self.assertEqual(required, placeholders)

    def test_key_runtime_state_present(self) -> None:
        self.assertIn("key_runtime_state", SUMMARY_SCHEMA["properties"])
        self.assertIn("key_runtime_state", SUMMARY_SCHEMA["required"])
        self.assertIn("Key Runtime State", SUMMARY_TEMPLATE)

    def test_relaxed_types(self) -> None:
        self.assertEqual(
            SUMMARY_SCHEMA["properties"]["plan_items"]["type"], ["array", "string"],
        )
        self.assertEqual(
            SUMMARY_SCHEMA["properties"]["flag_submission"]["type"], ["object", "string"],
        )

    def test_diagnosis_set_in_sync(self) -> None:
        src = (ROOT / "agent" / "Orchestrator.py").read_text(encoding="utf-8")
        self.assertIn('"key_runtime_state", "next_action"', src)

class AssemblyContractTest(unittest.TestCase):
    """O10/O11/O12：装配与主循环源码契约（AST 级断言）。"""

    def test_analysis_lock_wired(self) -> None:
        src = (ROOT / "main.py").read_text(encoding="utf-8")
        self.assertIn("analysis_lock = asyncio.Lock()", src)
        self.assertEqual(src.count("analysis_lock=analysis_lock,"), 2)  # attack+reserve

    def test_nudge_excludes_pending_only(self) -> None:
        src = (ROOT / "main.py").read_text(encoding="utf-8")
        # 触发条件（stalled_nudge/final_continuation 两处）已收紧为仅 in_progress；
        # 剩余一处 {"pending","in_progress"} 是终局续跑的未决项展示清单（合法保留）
        self.assertEqual(
            src.count('item.get("status") in {"pending", "in_progress"}'), 1,
        )
        self.assertGreaterEqual(src.count('item.get("status") == "in_progress"'), 2)

    def test_pending_hint_budget(self) -> None:
        src = (ROOT / "main.py").read_text(encoding="utf-8")
        self.assertIn("pending_hint_budget = 3", src)
        self.assertIn("pending_reports_force_collected", src)

    def test_resume_guard_compiles(self) -> None:
        ast.parse((ROOT / "main.py").read_text(encoding="utf-8"))
