"""压测 / 复盘回归批次（合并自 11 个历史测试文件）。

本文件由分批测试整合生成：各组用例保持原样，仅合并 import 与顶层命名，
重名符号以 `<来源模块>__<原名>` 前缀区分。
"""
from __future__ import annotations

from Tools.Plan import (
    create_add_plan_tool,
    create_update_plan_tool,
    push_plan_update,
)
from Tools.Plan import create_add_plan_tool, create_update_plan_tool
from Tools.target import normalize_target
from Tools.tooling import (
    AgentMaxIterationsError,
    run_expert_reply_with_continuation,
)
from Tools.tooling import (
    ScopedRejectionBreaker,
    _find_near_miss_host,
    _validate_scoped_command,
    create_scoped_shell_tool,
)
from agent.Attack import _build_skill_list
from agent.Captain import FAST_CAPTAIN_EXPERT, create_fast_captain_agent
from agent.Orchestrator import create_orchestrator_agent
from agent.categorize import CategoryDecision, evaluate_reclassification
from agentscope.message import Msg
from core.TaskState import HypothesisRecord, MissionState, Phase
from core.TaskState import MissionState, MissionStore
from core.TaskState import MissionState, MissionStore, Phase
from core.TaskState import MissionState, Phase
from core.TaskState import MissionState, normalize_flag_key
from main import (
    _commit_recon_reclassification,
    _max_react_iters,
    _mission_complexity,
)
from main import _steering_interrupt_kind
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from unittest.mock import patch
import asyncio
import json
import main
import re
import tempfile
import unittest


# ── 来源: test_press_regression_20261115.py — 20261115 压测回归（deepseek 0/6）修复测试。 ──
#    
#    Bug A fast experts 契约：triage/recon 映射急切 Agent → Captain._run_expert
#      ``await lazy.get()`` 抛 ``'Agent' object has no attribute 'get'``——同步派遣
#      裸异常喷回指挥官、后台派遣任务无声死亡（ready 永远为空 → 无限重派）。
#      修复：main._as_lazy 包装 + _background_worker except 记失败报告。
#    轮询退避：check_experts(wait=false) 无就绪报告但有任务在跑时等 20s 再复查。
#    收割等待：fast 指挥官死于 max_iters 且后台专家在跑时有界等待 180s 并代收报告。

ROOT = Path(__file__).resolve().parent.parent

def _chunk_text(chunk) -> str:
    content = getattr(chunk, "content", chunk)
    if isinstance(content, str):
        return content
    return "".join(getattr(b, "text", str(b)) for b in content)

class NonLazyExpertContractTest(unittest.TestCase):
    """Bug A：非 LazyAgent 专家条目不再让派遣裸炸，后台失败可收取。"""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = MissionStore(Path(self.temp.name) / "m.json")
        self.mission = MissionState(
            target="1.2.3.4", goal="获取 Flag", authorized=True,
        )
        self.mission.transition(Phase.RECON, "t")
        self.mission.transition(Phase.ANALYSIS, "t")
        # 复刻 20261115 故障现场：triage 映射急切构造的真实 Agent（无 .get）
        self.experts = {
            "attack": SimpleNamespace(name="attack-lazy"),
            "triage": SimpleNamespace(name="Iris - 文件分析专家"),  # 无 .get
        }

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _captain(self):
        return create_fast_captain_agent(
            model=SimpleNamespace(),
            experts=self.experts,
            mission=self.mission,
            store=self.store,
            event_callback=None,
            target="1.2.3.4",
            workdir=self.temp.name,
            timeout=5,
            max_iters=5,
        )

    def test_sync_spawn_returns_readable_error(self) -> None:
        captain = self._captain()
        spawn = asyncio.run(captain.toolkit.get_tool("spawn_expert"))
        result = _chunk_text(asyncio.run(spawn.call(
            role="triage", objective="分析附件", background=False,
        )))
        self.assertIn("专家执行失败", result)
        self.assertIn("has no attribute 'get'", result)

    def test_bg_failure_report_is_collectable(self) -> None:
        captain = self._captain()
        spawn = asyncio.run(captain.toolkit.get_tool("spawn_expert"))
        check = asyncio.run(captain.toolkit.get_tool("check_experts"))

        async def run() -> str:
            handle = _chunk_text(await spawn.call(
                role="triage", objective="分析附件", background=True,
            ))
            self.assertIn("triage#", handle)
            # 修复前：任务无声死亡 → ready 永远为空 → 永远"当前没有后台专家任务"
            collected = _chunk_text(await check.call(wait=True, timeout=5))
            return collected

        collected = asyncio.run(run())
        self.assertIn("已收取", collected)
        self.assertIn("has no attribute 'get'", collected)

class CheckExpertsBackoffTest(unittest.TestCase):
    """轮询退避：wait=false 无就绪报告但有任务在跑 → 等 20s 再复查。"""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = MissionStore(Path(self.temp.name) / "m.json")
        self.mission = MissionState(
            target="1.2.3.4", goal="获取 Flag", authorized=True,
        )
        self.mission.transition(Phase.RECON, "t")
        self.mission.transition(Phase.ANALYSIS, "t")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_wait_false_sleeps_when_tasks_running(self) -> None:
        slept = {"n": 0}

        async def fake_sleep(seconds):
            slept["n"] += 1
            slept["seconds"] = seconds
            # 模拟 20s 期间后台任务写入报告
            captain._lingshu_bg["ready"].append(
                {"role": "attack", "objective": "A", "report": "迟到的报告"}
            )

        captain = create_fast_captain_agent(
            model=SimpleNamespace(),
            experts={"attack": SimpleNamespace(name="lazy", get=AsyncMock())},
            mission=self.mission, store=self.store, event_callback=None,
            target="1.2.3.4", workdir=self.temp.name, timeout=5, max_iters=5,
        )
        bg = captain._lingshu_bg
        # 直接构造 running 状态（task.done()=False）
        loop = asyncio.new_event_loop()
        try:
            asyncio.set_event_loop(loop)
            pending = loop.create_future()
            bg["running"]["attack#1"] = {
                "role": "attack", "objective": "A", "task": _PendingTask(pending),
            }
            check = loop.run_until_complete(captain.toolkit.get_tool("check_experts"))
            with patch("agent.Captain.asyncio.sleep", new=fake_sleep):
                result = _chunk_text(loop.run_until_complete(check.call(wait=False)))
        finally:
            asyncio.set_event_loop(None)
            loop.close()
        self.assertEqual(slept["n"], 1)
        self.assertEqual(slept["seconds"], 20)
        self.assertIn("迟到的报告", result)

class _PendingTask:
    """task.done()=False 的最小鸭子类型（asyncio.wait 不可用时仅判 done）。"""

    def __init__(self, fut):
        self._fut = fut

    def done(self) -> bool:
        return self._fut.done()

    def __await__(self):
        return self._fut.__await__()

class FastHarvestContractTest(unittest.TestCase):
    """收割等待：max_iters 死亡路径在 fast 模式下等待后台并代收报告。"""

    def test_harvest_block_present_in_main(self) -> None:
        src = (ROOT / "main.py").read_text(encoding="utf-8")
        self.assertIn("background_reports_harvested", src)
        self.assertIn("收割", src)

    def test_as_lazy_wraps_eager_agents(self) -> None:
        src = (ROOT / "main.py").read_text(encoding="utf-8")
        self.assertIn("def _as_lazy(agent):", src)
        self.assertIn('"triage": _as_lazy(artifact_recon) or _as_lazy(recon),', src)
        self.assertIn('"recon": _as_lazy(network_recon) or _as_lazy(recon),', src)

class PollDisciplinePromptTest(unittest.TestCase):
    def test_prompt_has_polling_discipline(self) -> None:
        prompt = (ROOT / "agent" / "Prompt" / "FAST_CAPTAIN.md").read_text(
            encoding="utf-8",
        )
        self.assertIn("轮询纪律", prompt)
        self.assertIn("wait=true", prompt)


# ── 来源: test_optimization_loop_v4.py — 第一批优化闭环：结构化状态、二次分类与独立预算。 ──

class StructuredStateTest(unittest.TestCase):
    def test_fact_attempt_and_evidence_roundtrip(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="lingshu-v4-state-"))
        store = MissionStore(root / "mission.json")
        mission = MissionState(target="challenge", goal="获取 Flag", authorized=True)
        attempt = mission.begin_attempt("recon", "Iris", "challenge", {"focus": "file"})
        evidence = mission.add_evidence("Iris", "recon_report", "ELF 64-bit LSB executable")
        fact = mission.add_fact(
            "工具输出确认目标是 ELF 64-bit",
            "Iris",
            [evidence.id],
            category="pwn",
            confidence=0.95,
        )
        mission.finish_attempt(attempt, "success", "识别完成", [evidence.id], "high")
        store.save(mission)

        loaded = store.load()
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.facts[0].id, fact.id)
        self.assertEqual(loaded.attempts[0].status, "success")
        self.assertEqual(loaded.evidence_records[0].id, evidence.id)
        self.assertEqual(len(loaded.attempts), 1)

class ReclassificationIntegrationTest(unittest.TestCase):
    def test_authorized_http_network_target_keeps_web_primary_with_dex_attachment_signal(self) -> None:
        """HTTP 主攻击面不能因附件 DEX 文本信号漂移成 reverse。"""
        mission = MissionState(
            target="node4.example.test:27469",
            goal="获取 Flag；本地附件包含客户端材料",
            authorized=True,
            target_spec={"kind": "network"},
        )
        previous = CategoryDecision(
            primary="web",
            confidence=0.7,
            scores={"web": 3.5, "reverse": 1.0},
            evidence=["初始 HTTP/Web 线索"],
        )
        final, result, _ = _commit_recon_reclassification(
            mission,
            previous,
            "HTTP/1.1 200 OK\nServer: nginx\n附件分析输出: DEX",
            "Ethan - 网络侦察专家",
        )

        self.assertEqual(final.primary, "web")
        self.assertIn("reverse", final.secondary)
        self.assertTrue(mission.category_history[-1]["web_network_guard_applied"])
        self.assertIn("Web 网络主线护栏", result.reason)

    def test_markdown_protocol_field_is_http_evidence_for_web_guard(self) -> None:
        """侦察报告常用表格总结协议，不能只识别原始 HTTP 状态行。"""
        mission = MissionState(
            target="node4.example.test:26873",
            goal="获取 Flag；本地附件包含 DEX 客户端材料",
            authorized=True,
            target_spec={"kind": "network"},
        )
        previous = CategoryDecision(
            primary="web", confidence=0.5,
            scores={"web": 2.0, "reverse": 1.0},
            evidence=["题面 Web 线索"],
        )

        final, result, _ = _commit_recon_reclassification(
            mission,
            previous,
            "| **协议** | HTTP（仅 HTTP，不支持 HTTPS） |\n"
            "| 后端 | PHP 8.1.22 |\n附件检测：DEX",
            "Ethan - 网络侦察专家",
        )

        self.assertEqual(final.primary, "web")
        self.assertIn("reverse", final.secondary)
        self.assertTrue(mission.category_history[-1]["web_network_guard_applied"])
        self.assertIn("Web 网络主线护栏", result.reason)

    def test_recon_changes_final_category_and_attack_skills(self) -> None:
        mission = MissionState(target="challenge", goal="分析附件", authorized=True)
        previous = CategoryDecision(
            primary="unknown", confidence=0.0, scores={}, evidence=["初始无结论"],
        )
        final, result, evidence = _commit_recon_reclassification(
            mission,
            previous,
            "challenge: ELF 64-bit LSB executable, x86-64",
            "Iris - 文件分析专家",
        )
        self.assertTrue(result.accepted)
        # ELF 条件归属：纯 ELF（无远程服务线索）→ reverse，不再默认 pwn。
        self.assertEqual(final.primary, "reverse")
        self.assertEqual(mission.category_decision["primary"], "reverse")
        self.assertEqual(mission.category_history[-1]["evidence_id"], evidence.id)
        self.assertGreaterEqual(len(mission.facts), 1)

        skills = _build_skill_list(mission.category_decision, Path(__file__).parents[1])
        self.assertTrue(any("ctf-reverse" in item for item in skills))
        self.assertFalse(any("ctf-web" in item for item in skills))

    def test_same_recon_batch_is_not_scored_twice(self) -> None:
        previous = CategoryDecision(primary="unknown", confidence=0.0)
        report = "challenge: ELF 64-bit LSB executable"
        first = evaluate_reclassification(previous, [report])
        second = evaluate_reclassification(
            previous,
            [report],
            seen_evidence_fingerprints={first.evidence_fingerprint},
        )
        self.assertTrue(first.accepted)
        self.assertFalse(second.accepted)
        self.assertIn("重复计分", second.reason)

class IndependentBudgetTest(unittest.TestCase):
    def test_simple_and_complex_have_different_budgets(self) -> None:
        spec = normalize_target("http://127.0.0.1:8080")
        simple_decision = CategoryDecision(
            primary="web", confidence=1.0, scores={"web": 4.0},
        )
        complex_decision = CategoryDecision(primary="unknown", confidence=0.0)
        self.assertEqual(_mission_complexity(spec, "获取 Flag", None, simple_decision), "simple")
        self.assertEqual(_mission_complexity(spec, "获取 Flag", None, complex_decision), "complex")
        self.assertLess(
            _max_react_iters("network", "attack", "simple"),
            _max_react_iters("network", "attack", "complex"),
        )

class RemovedBudgetCompatibilityTest(unittest.TestCase):
    def test_legacy_budget_fields_are_discarded_on_load(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="lingshu-no-budget-"))
        store = MissionStore(root / "mission.json")
        mission = MissionState(target="t", goal="g", authorized=True)
        payload = mission.to_dict()
        payload["action_budget"] = {"limit": 1, "used": 1}
        payload["tool_budget"] = {"limit": 1, "used": 1}
        store.path.write_text(__import__("json").dumps(payload), encoding="utf-8")
        loaded = store.load()
        self.assertFalse(hasattr(loaded, "action_budget"))
        self.assertFalse(hasattr(loaded, "tool_budget"))


# ── 来源: test_mission_force_convergence.py — P0-B 任务确定性收敛回归测试（c5ca9b2b 复盘）。 ──
#    
#    覆盖 MissionState.finalize_as_failed：
#    - 计划项 in_progress→failed、pending→skipped，completed 不动；
#    - success 置 False；summary 为空时写入原因，非空时保留；
#    - 审计链记录 mission_force_failed（含未决假设数）与 phase_transition→FAILED；
#    - 已是终态时不重复迁移；假设记录保持原状。

def _mission() -> MissionState:
    return MissionState(target="127.0.0.1", goal="获取 Flag", authorized=True)

class FinalizeAsFailedTest(unittest.TestCase):
    def test_plan_items_finalized_and_phase_converged(self) -> None:
        m = _mission()
        m.plan_items = [
            {"id": "p1", "status": "completed"},
            {"id": "p2", "status": "in_progress"},
            {"id": "p3", "status": "pending"},
        ]
        m.hypotheses = [HypothesisRecord(id="h1", statement="s", status="testing")]
        m.transition(Phase.RECON, "正常推进")
        m.transition(Phase.ANALYSIS, "分析中")

        m.finalize_as_failed("停止且无显式收尾")

        statuses = {item["id"]: item["status"] for item in m.plan_items}
        self.assertEqual(statuses, {"p1": "completed", "p2": "failed", "p3": "skipped"})
        self.assertIs(m.success, False)
        self.assertEqual(m.phase, Phase.FAILED)
        self.assertIn("停止且无显式收尾", m.summary)
        actions = [e.action for e in m.events]
        self.assertIn("mission_force_failed", actions)
        self.assertIn("phase_transition", actions)

    def test_existing_summary_preserved(self) -> None:
        m = _mission()
        m.summary = "专家已有结论文本"
        m.finalize_as_failed("强制失败原因")
        self.assertEqual(m.summary, "专家已有结论文本")
        # 原因仍保留在审计事件中
        event = next(e for e in m.events if e.action == "mission_force_failed")
        self.assertEqual(event.details["reason"], "强制失败原因")

    def test_no_double_transition_from_terminal(self) -> None:
        m = _mission()
        m.transition(Phase.FAILED, "已经失败")
        before_events = len(m.events)
        m.finalize_as_failed("重复调用")
        self.assertEqual(m.phase, Phase.FAILED)
        transitions = [
            e for e in m.events[before_events:] if e.action == "phase_transition"
        ]
        self.assertEqual(transitions, [])

    def test_unresolved_hypotheses_counted_not_mutated(self) -> None:
        m = _mission()
        m.hypotheses = [
            HypothesisRecord(id="h1", statement="a", status="testing"),
            HypothesisRecord(id="h2", statement="b", status="confirmed"),
            HypothesisRecord(id="h3", statement="c", status="proposed"),
        ]
        m.finalize_as_failed("停摆")
        statuses = {h.id: h.status for h in m.hypotheses}
        self.assertEqual(
            statuses, {"h1": "testing", "h2": "confirmed", "h3": "proposed"},
        )
        event = next(e for e in m.events if e.action == "mission_force_failed")
        self.assertEqual(event.details["unresolved_hypotheses"], 2)


# ── 来源: test_scope_guard_feedback.py — P0-A 范围护栏反馈链路回归测试（e593054a 复盘）。 ──
#    
#    覆盖：
#    - 网络拒绝报错回显授权目标原文与复制指令；
#    - 近似拼写主机名检测（裸域名 + URL 形式），正确目标不误报；
#    - 同因连败熔断：连续 3 次同原因被拒后错误文本追加升级提示，成功执行后重置。

TARGET = "node6.anna.nssctf.cn:22272"
TYPO_HOST = "node6.anna.nssf.cn"

class ScopeGuardMessageTest(unittest.TestCase):
    def test_rejection_echoes_authorized_target(self) -> None:
        with self.assertRaises(PermissionError) as ctx:
            _validate_scoped_command(
                f"nmap -Pn -p 22272 {TYPO_HOST}", TARGET, None,
            )
        message = str(ctx.exception)
        self.assertIn("node6.anna.nssctf.cn:22272", message)
        self.assertIn("原样复制", message)

    def test_near_miss_hint_for_typoed_hostname(self) -> None:
        hint = _find_near_miss_host(f"nmap -Pn {TYPO_HOST}", [TARGET])
        self.assertEqual(hint, TYPO_HOST)
        with self.assertRaises(PermissionError) as ctx:
            _validate_scoped_command(
                f"nmap -Pn -p 22272 {TYPO_HOST}", TARGET, None,
            )
        self.assertIn("拼写错误", str(ctx.exception))
        self.assertIn(TYPO_HOST, str(ctx.exception))

    def test_near_miss_hint_inside_url_form(self) -> None:
        command = f"curl -v --connect-timeout 10 http://{TYPO_HOST}:22272/"
        hint = _find_near_miss_host(command, [TARGET])
        self.assertEqual(hint, TYPO_HOST)

    def test_correct_bare_host_is_not_flagged_as_typo(self) -> None:
        # 授权目标是 host:port；命令中出现正确的裸主机名不算拼写错误
        hint = _find_near_miss_host("nmap -Pn node6.anna.nssctf.cn", [TARGET])
        self.assertEqual(hint, "")
        try:
            _validate_scoped_command(
                "curl http://node6.anna.nssctf.cn/", TARGET, None,
            )
        except PermissionError as exc:  # 拒绝可以发生（旧行为），但不得误报
            self.assertNotIn("拼写错误", str(exc))

    def test_unrelated_host_gets_no_hint(self) -> None:
        hint = _find_near_miss_host("curl http://example.com", ["10.0.0.5:8080"])
        self.assertEqual(hint, "")

    def test_breaker_message_embedded_in_permission_error(self) -> None:
        breaker = ScopedRejectionBreaker(threshold=3)
        reason = "网络命令必须显式包含本次授权目标。授权目标原文：「x」。"
        self.assertEqual(breaker.record(reason), "")
        self.assertEqual(breaker.record(reason), "")
        third = breaker.record(reason)
        self.assertIn("[范围护栏熔断]", third)
        self.assertIn("连续出现 3 次", third)
        other = breaker.record("命令为空、过长或包含非法字符")
        self.assertNotIn("[范围护栏熔断]", other)

class ScopeGuardBreakerIntegrationTest(unittest.IsolatedAsyncioTestCase):
    async def test_consecutive_rejections_escalate_then_reset_on_success(self) -> None:
        tool = create_scoped_shell_tool(
            TARGET, cwd=tempfile.mkdtemp(prefix="lingshu-breaker-"), timeout=10, role="test",
        )
        messages: list[str] = []
        for index in range(3):
            with self.assertRaises(PermissionError) as ctx:
                await tool(command=f"nmap -Pn {TYPO_HOST} -p 22 --open | head -{index}")
            messages.append(str(ctx.exception))
        self.assertNotIn("[范围护栏熔断]", messages[0])
        self.assertNotIn("[范围护栏熔断]", messages[1])
        self.assertIn("[范围护栏熔断]", messages[2])

        # 本地命令成功执行 → 计数重置
        await tool(command="echo noop-ok")
        with self.assertRaises(PermissionError) as ctx:
            await tool(command=f"nmap -Pn {TYPO_HOST}")
        self.assertNotIn("[范围护栏熔断]", str(ctx.exception))


# ── 来源: test_steering_interrupt_kind.py — steering 中断三态分类回归测试（cf6adcd1 复盘）。 ──
#    
#    故障机制：操作员在 bootstrap 侦察阶段发送情报消息 → api steering 路径
#    写入 queue/pending 并中断 Agent → bootstrap 的 CancelledError 处理器
#    无条件 re-raise → run_mission 无外层 CancelledError 处理器 → api 层
#    一律记"任务已被用户取消"。
#    
#    `_steering_interrupt_kind` 对 CancelledError 来源做无副作用分类，
#    bootstrap 处理器据其三态决策：stop/unknown → re-raise，intel → 降级继续。

class SteeringInterruptKindTest(unittest.TestCase):
    def test_stop_when_cancel_requested(self) -> None:
        # cancel 端点：cancel_requested=True 且清空队列
        state = {
            "cancel_requested": True,
            "pending": None,
            "processed": False,
            "queue": [],
        }
        self.assertEqual(_steering_interrupt_kind(state), "stop")

    def test_intel_when_queue_has_items(self) -> None:
        # send_message 路径：queue 追加情报，从不写 cancel_requested
        state = {
            "pending": "密码是5位数字组成的",
            "processed": False,
            "queue": ["密码是5位数字组成的"],
        }
        self.assertEqual(_steering_interrupt_kind(state), "intel")

    def test_intel_when_pending_unconsumed(self) -> None:
        state = {"pending": "webshell 在 /tmp", "processed": False, "queue": []}
        self.assertEqual(_steering_interrupt_kind(state), "intel")

    def test_unknown_when_queue_empty_and_pending_consumed(self) -> None:
        state = {"pending": None, "processed": True, "queue": []}
        self.assertEqual(_steering_interrupt_kind(state), "unknown")

    def test_unknown_when_pending_consumed_even_with_value(self) -> None:
        # processed=True 表示 pending 已被消费过，不能再当作未读情报
        state = {"pending": "旧情报", "processed": True, "queue": []}
        self.assertEqual(_steering_interrupt_kind(state), "unknown")

    def test_unknown_for_missing_or_invalid_state(self) -> None:
        self.assertEqual(_steering_interrupt_kind(None), "unknown")
        self.assertEqual(_steering_interrupt_kind({}), "unknown")
        self.assertEqual(_steering_interrupt_kind({"queue": []}), "unknown")

    def test_queue_takes_precedence_over_stale_processed_pending(self) -> None:
        state = {"pending": "旧", "processed": True, "queue": ["新情报"]}
        self.assertEqual(_steering_interrupt_kind(state), "intel")


# ── 来源: test_operator_intel.py — 操作员情报登记（e9e3310f 复盘）：情报必须有自己的 Evidence。 ──
#    
#    2026-11-28 会话 e9e3310f：操作员在首轮侦察期间插话，run_mission 走
#    「情报到达 → 降级继续」分支时直接 add_fact(..., [])，被 Fact 的证据不变量
#    拦下抛 ValueError，整单以「任务异常」收尾。本用例锁住两件事：
#    
#    - 救任务的路径必须真的能登记情报（先 Evidence 后 Fact）；
#    - 证据不变量本身不能被放宽。

class OperatorIntelRecordingTest(unittest.TestCase):
    def setUp(self) -> None:
        self.mission = MissionState(
            target="10.0.0.5", goal="探测目标开放端口", authorized=True,
        )

    def test_intel_is_recorded_as_evidence_backed_fact(self) -> None:
        evidence_id = main._record_operator_intel(
            self.mission, "目标已开放 8080，疑似 Tomcat 管理端",
        )

        self.assertEqual(len(self.mission.evidence_records), 1)
        evidence = self.mission.evidence_records[0]
        self.assertEqual(evidence.id, evidence_id)
        self.assertEqual(evidence.source, "operator")
        self.assertEqual(evidence.kind, "operator_intel")
        self.assertIn("Tomcat", evidence.summary)

        self.assertEqual(len(self.mission.facts), 1)
        fact = self.mission.facts[0]
        self.assertEqual(fact.evidence_ids, [evidence_id])
        self.assertEqual(fact.source, "operator")

    def test_intel_fact_enters_audit_chain(self) -> None:
        main._record_operator_intel(self.mission, "情报一")
        actions = [event.action for event in self.mission.events]
        self.assertIn("evidence_added", actions)
        self.assertIn("fact_added", actions)

    def test_empty_evidence_still_rejected_for_other_callers(self) -> None:
        with self.assertRaises(ValueError):
            self.mission.add_fact("无证据支撑的事实", "operator", [])

    def test_phase_is_untouched_by_intel_recording(self) -> None:
        before = self.mission.phase
        main._record_operator_intel(self.mission, "情报二")
        self.assertEqual(self.mission.phase, before)
        self.assertNotEqual(self.mission.phase, Phase.FAILED)


# ── 来源: test_expert_reply_continuation.py — P2 专家回复补轮续跑回归测试（c5ca9b2b 复盘）。 ──
#    
#    覆盖 ``run_expert_reply_with_continuation``：
#    - 正常文本直接返回；
#    - 超迭代补一轮后产出的报告被返回；连续超迭代才上抛；
#    - 空回复先从 agent.state.context 兜底提取，恢复文本带来源标注；
#    - 兜底取不到时补一轮；补轮后仍为空返回空串；
#    - CancelledError 直接透传（不吞 steering/停止请求）。
#    
#    用 fake agent + patch ``run_interruptible_agent_reply`` 隔离模型依赖。

def _msg(role: str, text: str) -> Msg:
    return Msg(name="t", role=role, content=[{"type": "text", "text": text}])

class _FakeAgent:
    name = "FakeExpert"

    def __init__(self, context: list | None = None) -> None:
        self.state = type("S", (), {"context": context or []})()

def _fake_reply_factory(outcomes: list):
    """依次消费 outcomes：str=正常返回文本，Exception=抛出。"""
    calls = {"n": 0}

    async def _fake(agent, inputs, prefix="", on_event=None):
        index = calls["n"]
        calls["n"] += 1
        outcome = outcomes[min(index, len(outcomes) - 1)]
        if isinstance(outcome, Exception):
            raise outcome
        return _msg("assistant", outcome)

    return _fake, calls

class ContinuationTest(unittest.IsolatedAsyncioTestCase):
    async def test_normal_text_returned_directly(self) -> None:
        fake, calls = _fake_reply_factory(["最终报告"])
        with patch("Tools.tooling.run_interruptible_agent_reply", fake):
            text = await run_expert_reply_with_continuation(
                _FakeAgent(), _msg("user", "q"), label="X",
            )
        self.assertEqual(text, "最终报告")
        self.assertEqual(calls["n"], 1)

    async def test_max_iters_gets_continuation_round(self) -> None:
        fake, calls = _fake_reply_factory(
            [AgentMaxIterationsError("max"), "补轮后的报告"],
        )
        with patch("Tools.tooling.run_interruptible_agent_reply", fake):
            text = await run_expert_reply_with_continuation(
                _FakeAgent(), _msg("user", "q"), label="X",
            )
        self.assertEqual(text, "补轮后的报告")
        self.assertEqual(calls["n"], 2)

    async def test_max_iters_twice_raises(self) -> None:
        fake, _ = _fake_reply_factory([AgentMaxIterationsError("max")])
        with patch("Tools.tooling.run_interruptible_agent_reply", fake):
            with self.assertRaises(AgentMaxIterationsError):
                await run_expert_reply_with_continuation(
                    _FakeAgent(), _msg("user", "q"), label="X",
                )

    async def test_empty_reply_recovered_from_context(self) -> None:
        agent = _FakeAgent(
            [
                _msg("user", "任务开始"),
                _msg("assistant", "截断前的报告残段"),
                _msg("assistant", "   "),  # 空白最终消息
            ]
        )
        fake, _ = _fake_reply_factory([""])
        with patch("Tools.tooling.run_interruptible_agent_reply", fake):
            text = await run_expert_reply_with_continuation(
                agent, _msg("user", "q"), label="X",
            )
        self.assertIn("恢复机制", text)
        self.assertIn("截断前的报告残段", text)

    async def test_empty_reply_without_context_gets_retry_round(self) -> None:
        agent = _FakeAgent([_msg("user", "任务开始")])  # 无 assistant 消息
        fake, calls = _fake_reply_factory(["", "补轮后终于输出"])
        with patch("Tools.tooling.run_interruptible_agent_reply", fake):
            text = await run_expert_reply_with_continuation(
                agent, _msg("user", "q"), label="X",
            )
        self.assertEqual(text, "补轮后终于输出")
        self.assertEqual(calls["n"], 2)

    async def test_empty_after_retry_returns_empty_string(self) -> None:
        agent = _FakeAgent([_msg("user", "任务开始")])
        fake, calls = _fake_reply_factory(["", ""])
        with patch("Tools.tooling.run_interruptible_agent_reply", fake):
            text = await run_expert_reply_with_continuation(
                agent, _msg("user", "q"), label="X",
            )
        self.assertEqual(text, "")
        self.assertEqual(calls["n"], 2)  # 不无限补轮

    async def test_cancelled_error_propagates_immediately(self) -> None:
        async def _cancel(agent, inputs, prefix="", on_event=None):
            raise asyncio.CancelledError()

        with patch("Tools.tooling.run_interruptible_agent_reply", _cancel):
            with self.assertRaises(asyncio.CancelledError):
                await run_expert_reply_with_continuation(
                    _FakeAgent(), _msg("user", "q"), label="X",
                )


# ── 来源: test_checkpoints.py — 安全检查点测试：计划变更 / 派遣 / 审批 / 终态写 checkpoint.json。 ──

def _fixture() -> tuple[MissionStore, MissionState, Path]:
    base = Path(tempfile.mkdtemp(prefix="lingshu-cp-"))
    store = MissionStore(base / "mission.json")
    cp = base / "workspace" / "mission" / "checkpoint.json"
    store.bind_checkpoint_path(cp)
    mission = MissionState(target="127.0.0.1", goal="g", authorized=True)
    return store, mission, cp

class PlanCheckpointTest(unittest.IsolatedAsyncioTestCase):
    async def test_add_plan_writes_checkpoint(self) -> None:
        store, mission, cp = _fixture()
        tool = create_add_plan_tool(mission, store, None)
        result = await tool(
            id=1, content="侦察端口", phase="recon",
        )
        self.assertIn("p1", str(result))
        self.assertTrue(cp.is_file(), "AddPlan 后必须写 checkpoint.json")
        data = json.loads(cp.read_text(encoding="utf-8"))
        self.assertGreaterEqual(data["checkpoint_seq"], 1)
        self.assertEqual(data["resume_status"], "running")
        self.assertEqual(len(data["plan_items"]), 1)
        # 权威 JSON 也更新
        self.assertTrue(store.path.is_file())

    async def test_update_plan_advances_checkpoint_seq(self) -> None:
        store, mission, cp = _fixture()
        add = create_add_plan_tool(mission, store, None)
        await add(id=1, content="侦察", phase="recon")
        seq_after_add = json.loads(cp.read_text(encoding="utf-8"))["checkpoint_seq"]

        update = create_update_plan_tool(mission, store, None)
        await update(id="p1", status="completed", evidence="nmap 结果")

        data = json.loads(cp.read_text(encoding="utf-8"))
        self.assertGreater(data["checkpoint_seq"], seq_after_add)
        self.assertEqual(data["plan_items"][0]["status"], "completed")
        self.assertEqual(data["plan_items"][0]["evidence"], "nmap 结果")

class OrchestratorCheckpointTest(unittest.IsolatedAsyncioTestCase):
    async def test_terminal_checkpoint_is_resumable_proof(self) -> None:
        """终态 checkpoint：resume 时能直接判定 terminal 不重放。"""
        store, mission, cp = _fixture()
        mission.transition(Phase.RECON, "开始")
        mission.transition(Phase.ANALYSIS, "分析")
        mission.transition(Phase.COMPLETED, "拿到 Flag")
        mission.success = True
        mission.flag = "flag{ok}"
        mission.resume_status = "terminal"
        store.checkpoint(mission, "mission_terminal")

        loaded = store.load()
        self.assertEqual(loaded.phase, Phase.COMPLETED)
        self.assertEqual(loaded.resume_status, "terminal")
        self.assertEqual(loaded.flag, "flag{ok}")
        # checkpoint.json 镜像一致
        data = json.loads(cp.read_text(encoding="utf-8"))
        self.assertEqual(data["phase"], "completed")
        self.assertEqual(data["resume_status"], "terminal")


# ── 来源: test_plan_event_dedupe.py — plan_updated 事件去重与终态停播（2026-11-15 压测复盘）回归测试。 ──
#    
#    证据：driver-20261115.log 同一秒广播 2~3 条内容完全相同的"计划更新
#    （6 项）"（全天 12 个重复时间点、19 条多余事件）；任务 completed
#    （17:11:56）后仍继续广播 3 次（17:12:12×2、17:12:20）。
#    
#    修复（Tools/Plan.py）：
#    - push_plan_update 按条目内容指纹（json→sha256）去重，终态快照只广播一次；
#    - _commit（AddPlan/UpdatePlan/DeletePlan 路径）在任务终态后不再广播，
#      审计与权威 JSON 照常落盘。

def _test_plan_event_dedupe__chunk_text(chunk) -> str:
    content = getattr(chunk, "content", chunk)
    if isinstance(content, str):
        return content
    return "".join(getattr(b, "text", str(b)) for b in content)

def _test_plan_event_dedupe__mission() -> MissionState:
    mission = MissionState(
        target="10.10.10.5", goal="对授权目标完成渗透测试评估", authorized=True,
    )
    mission.transition(Phase.RECON, "t")
    mission.transition(Phase.ANALYSIS, "t")
    return mission

class PlanEventDedupeTest(unittest.TestCase):
    """同内容变更只广播一次；内容真实变化仍正常广播。"""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = MissionStore(Path(self.temp.name) / "m.json")
        self.mission = _test_plan_event_dedupe__mission()
        self.events: list[tuple[str, dict]] = []

        def callback(event_type: str, **payload) -> None:
            self.events.append((event_type, payload))

        self.callback = callback
        self.add = create_add_plan_tool(self.mission, self.store, callback)
        self.update = create_update_plan_tool(self.mission, self.store, callback)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _plan_events(self) -> int:
        return sum(1 for etype, _ in self.events if etype == "plan_updated")

    def test_add_then_duplicate_update_emits_once(self) -> None:
        asyncio.run(self.add.call(id=1, content="侦察目标端口", phase="recon"))
        self.assertEqual(self._plan_events(), 1)

        # 同值 UpdatePlan ×2：内容指纹一致 → 只广播一次
        asyncio.run(self.update.call(id="p1", status="in_progress"))
        asyncio.run(self.update.call(id="p1", status="in_progress"))
        self.assertEqual(self._plan_events(), 2)

        # 内容真实变化 → 正常广播
        asyncio.run(self.update.call(id="p1", status="failed", evidence="端口不可达"))
        self.assertEqual(self._plan_events(), 3)
        self.assertEqual(self.mission.plan_items[0]["status"], "failed")

    def test_identical_snapshot_push_deduped(self) -> None:
        # 直接模拟收尾多路径 finalize：同内容重复 push 只发一次
        push_plan_update(self.mission, self.callback)
        push_plan_update(self.mission, self.callback)
        push_plan_update(self.mission, self.callback)
        self.assertEqual(self._plan_events(), 1)

    def test_no_callback_is_noop(self) -> None:
        # event_callback=None（CLI 静默路径）不应抛错
        push_plan_update(self.mission, None)

class TerminalPlanBroadcastTest(unittest.TestCase):
    """终态后：计划维护工具不再广播；终态快照只广播一次。"""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = MissionStore(Path(self.temp.name) / "m.json")
        self.mission = _test_plan_event_dedupe__mission()
        self.events: list[tuple[str, dict]] = []
        self.callback = lambda etype, **payload: self.events.append((etype, payload))
        self.add = create_add_plan_tool(self.mission, self.store, self.callback)
        self.update = create_update_plan_tool(self.mission, self.store, self.callback)
        asyncio.run(self.add.call(id=1, content="侦察目标端口", phase="recon"))

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _plan_events(self) -> int:
        return sum(1 for etype, _ in self.events if etype == "plan_updated")

    def test_update_after_terminal_emits_no_event(self) -> None:
        self.mission.transition(Phase.COMPLETED, "test")
        result = _test_plan_event_dedupe__chunk_text(asyncio.run(self.update.call(
            id="p1", status="completed", evidence="已验证",
        )))
        # 变更本身生效（权威 JSON / 审计照常），但 SSE 不再广播
        self.assertIn("已更新", result)
        self.assertEqual(self.mission.plan_items[0]["status"], "completed")
        self.assertEqual(self._plan_events(), 1)  # 仅 AddPlan 那一条

    def test_terminal_snapshot_broadcast_exactly_once(self) -> None:
        # complete_mission 形态：终态固化后的第一条快照允许广播一次
        # （前端依赖它看到 in_progress→completed/skipped 的最终标记），
        # 之后的任何再广播（同内容或内容又变）一律拦截。
        self.mission.transition(Phase.COMPLETED, "test")
        for item in self.mission.plan_items:
            item["status"] = "completed"
        push_plan_update(self.mission, self.callback)
        self.assertEqual(self._plan_events(), 2)

        # 同内容重放（run_mission 失败收敛路径重复 finalize）
        push_plan_update(self.mission, self.callback)
        # 终态后又发生内容变化（越权变更）→ 仍不再广播
        self.mission.plan_items[0]["status"] = "failed"
        push_plan_update(self.mission, self.callback)
        self.assertEqual(self._plan_events(), 2)


# ── 来源: test_rejected_keys_injection.py — dispatch_attack 注入已判错候选排除集（2026-11-15 压测复盘）回归测试。 ──
#    
#    背景：attempt#13561 对正确内容 Y0u_know_broadca5t_att4ck 连续 6 次
#    换壳提交被判错。修复：Orchestrator 组装 Attack 派发上下文时，若
#    mission.nss_rejected_keys 非空则注入排除集提示（最近 20 条、每条
#    截断 64 字符），Attack/Orchestrator 提示词同步补核对要求。

REJECTED_HEADER = "【已判错候选（归一化键，禁止再次提交其任何变体）】"

def _test_rejected_keys_injection__chunk_text(chunk) -> str:
    content = getattr(chunk, "content", chunk)
    if isinstance(content, str):
        return content
    return "".join(getattr(b, "text", str(b)) for b in content)

def _test_rejected_keys_injection__mission() -> MissionState:
    mission = MissionState(
        target="10.10.10.5", goal="完成 CTF 解题", authorized=True,
    )
    mission.transition(Phase.RECON, "t")
    mission.transition(Phase.ANALYSIS, "t")
    return mission

class RejectedKeysInjectionTest(unittest.TestCase):
    """排除集注入：非空注入、为空不注入、超限截断。"""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = MissionStore(Path(self.temp.name) / "m.json")
        self.mission = _test_rejected_keys_injection__mission()
        self.mission.exploitation_approved = True

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _dispatch_and_capture(self) -> tuple[str, str]:
        captured = {}

        async def fake_reply(agent, msg, **kwargs):
            captured["content"] = msg.content
            return "Attack 报告：无可行候选"

        agent = create_orchestrator_agent(
            model=SimpleNamespace(),
            recon_agent=SimpleNamespace(name="Ethan"),
            attack_agent=SimpleNamespace(name="Mike"),
            reserve_agent=SimpleNamespace(name="Ryan"),
            mission=self.mission, store=self.store, max_iters=5,
        )
        tool = asyncio.run(agent.toolkit.get_tool("dispatch_attack"))
        with patch(
            "agent.Orchestrator.run_expert_reply_with_continuation",
            new=fake_reply,
        ):
            result = _test_rejected_keys_injection__chunk_text(asyncio.run(tool.call(
                target_info="x", objective="寻找 Flag",
            )))
        return result, _test_rejected_keys_injection__chunk_text(
            type("M", (), {"content": captured["content"]})()
        )

    def test_injects_when_rejected_keys_present(self) -> None:
        self.mission.nss_rejected_keys = ["y0u_know_broadca5t_att4ck"]
        _, content = self._dispatch_and_capture()
        self.assertIn(REJECTED_HEADER, content)
        self.assertIn("y0u_know_broadca5t_att4ck", content)

    def test_no_injection_when_empty(self) -> None:
        self.mission.nss_rejected_keys = []
        _, content = self._dispatch_and_capture()
        self.assertNotIn(REJECTED_HEADER, content)

    def test_caps_to_recent_20_and_truncates_64(self) -> None:
        self.mission.nss_rejected_keys = [f"key_{i:02d}" for i in range(30)]
        self.mission.nss_rejected_keys.append("z" * 100)
        _, content = self._dispatch_and_capture()
        self.assertIn(REJECTED_HEADER, content)
        # 最近 20 条：key_11..key_29 + 100 字符长键（截断为 64）
        self.assertIn("key_29", content)
        self.assertIn("key_11", content)
        self.assertNotIn("key_10", content)
        self.assertNotIn("z" * 65, content)
        self.assertIn("z" * 64, content)


# ── 来源: test_flag_variant_guard.py — normalize_flag_key 与 MissionState.nss_rejected_keys 的变体拦截单测。 ──
#    
#    依据 2026-11-15 通宵压测复盘（attempt#13561 六连错 / #13549 误拒）：
#    NSSCTF Arena 按题目原生格式校验 flag（不限定 NSSCTF{} 前缀），
#    包装壳与大小写不影响判定内容——同内容换壳变体应归一化同键，
#    供 submit_nss_flag 在提交层拦截，避免重复消耗平台错误次数。

class NormalizeFlagKeyTest(unittest.TestCase):
    BASE = "NSSCTF{Y0u_know_broadca5t_att4ck}"

    def test_case_variant_shares_key(self):
        """大小写变体（真实复盘案例：Y0u… 与 y0u…）应归一化同键。"""
        self.assertEqual(
            normalize_flag_key(self.BASE),
            normalize_flag_key("NSSCTF{y0u_know_broadca5t_att4ck}"),
        )

    def test_nested_wrapper_stripped(self):
        """双重包裹（真实复盘案例：NSSCTF{LitCTF{...}}）应剥到内层内容。"""
        self.assertEqual(
            normalize_flag_key(self.BASE),
            normalize_flag_key("NSSCTF{LitCTF{Y0u_know_broadca5t_att4ck}}"),
        )

    def test_native_prefix_shares_key(self):
        """原生前缀（LitCTF{...}）与换壳版本同键。"""
        self.assertEqual(
            normalize_flag_key(self.BASE),
            normalize_flag_key("LitCTF{Y0u_know_broadca5t_att4ck}"),
        )

    def test_leet_difference_is_different_key(self):
        """内容实质不同（leet 改写：broadca5t → broadcast）不算变体。"""
        self.assertNotEqual(
            normalize_flag_key(self.BASE),
            normalize_flag_key("NSSCTF{You_know_broadcast_attack}"),
        )

    def test_bare_text_matches_content(self):
        """裸文本与带壳版本同键（内容相同）。"""
        self.assertEqual(
            normalize_flag_key("NSSCTF{abc_def}"),
            normalize_flag_key("abc_def"),
        )

    def test_empty_and_plain(self):
        """空串与纯文本安全返回（纯文本去空白后归一化）。"""
        self.assertEqual(normalize_flag_key(""), "")
        self.assertEqual(normalize_flag_key("plain text"), "plaintext")
        self.assertEqual(normalize_flag_key(None), "")

class MissionStateRejectedKeysTest(unittest.TestCase):
    def _mission(self) -> MissionState:
        return MissionState(target="10.0.0.1", goal="获取 Flag", authorized=True)

    def test_default_empty_list(self):
        self.assertEqual(self._mission().nss_rejected_keys, [])

    def test_append_and_case_insensitive_hit(self):
        mission = self._mission()
        mission.nss_rejected_keys.append(normalize_flag_key("NSSCTF{Wrong_Flag}"))
        self.assertIn(normalize_flag_key("nssctf{wrong_flag}"), mission.nss_rejected_keys)
