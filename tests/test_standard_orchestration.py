"""标准模式调度与派工（合并自 5 个历史测试文件）。

本文件由分批测试整合生成：各组用例保持原样，仅合并 import 与顶层命名，
重名符号以 `<来源模块>__<原名>` 前缀区分。
"""
from __future__ import annotations

from Tools.tooling import LazyAgent, reset_expert_context
from agent import governor
from agent.Orchestrator import _REPORT_RETURN_LIMIT, _bounded_report, create_orchestrator_agent
from agent.Orchestrator import create_orchestrator_agent
from core.TaskState import MissionState, MissionStore, Phase
from core.TaskState import MissionState, Phase
from main import _fast_pending_report_hint
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
import asyncio
import re
import tempfile
import unittest


# ── 来源: test_orchestrator_parallel.py — 标准模式 Orchestrator 后台并行派遣与 Brain 顾问测试。 ──
#    
#    覆盖 P5（recon/reverse background=true / check_experts / 主循环窥视通道）
#    与 P6（consult_brain 挂载与咨询语义）。审计链保留性经事件断言锁定。
#    fast 模式行为由 tests/test_parallel_experts.py 与 test_fast_mode.py 锁定，此处不重复。

def _chunk_text(chunk) -> str:
    content = getattr(chunk, "content", chunk)
    if isinstance(content, str):
        return content
    return "".join(getattr(b, "text", str(b)) for b in content)

def _expert(name: str) -> SimpleNamespace:
    return SimpleNamespace(name=name)

def _mission() -> MissionState:
    mission = MissionState(target="127.0.0.1", goal="对授权目标完成渗透测试评估", authorized=True)
    mission.transition(Phase.RECON, "test")
    mission.transition(Phase.ANALYSIS, "test")
    return mission

def _fetch_tool(agent, name: str):
    """取工具；不存在时返回 None（不假设 toolkit 的缺失行为）。"""
    try:
        return asyncio.run(agent.toolkit.get_tool(name))
    except Exception:
        return None

class OrchestratorParallelTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = MissionStore(Path(self.temp.name) / "mission.json")
        self.mission = _mission()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _orchestrator(self, brain_agent=None):
        orchestrator = create_orchestrator_agent(
            model=SimpleNamespace(),
            recon_agent=_expert("Ethan - 网络侦察专家"),
            attack_agent=_expert("Mike - Web 渗透专家"),
            reserve_agent=_expert("Ryan - 逆向程序专家"),
            mission=self.mission,
            store=self.store,
            event_callback=None,
            approval_callback=None,
            scope_registry=None,
            max_iters=5,
            brain_agent=brain_agent,
        )
        self.bg = orchestrator._lingshu_bg
        return orchestrator

    def _tool(self, agent, name: str):
        return asyncio.run(agent.toolkit.get_tool(name))

    # ── P5：后台派遣 ──────────────────────────────────────────────

    def test_background_recon_returns_handle_then_collectable(self) -> None:
        orchestrator = self._orchestrator()
        dispatch = self._tool(orchestrator, "dispatch_recon")
        check = self._tool(orchestrator, "check_experts")

        async def run() -> tuple[str, str]:
            handle = _chunk_text(await dispatch.call(focus="端口补扫", background=True))
            collected = _chunk_text(await check.call(wait=True, timeout=5))
            return handle, collected

        with patch(
            "agent.Orchestrator.run_expert_reply_with_continuation",
            new=AsyncMock(return_value="侦察完成：80/tcp 开放"),
        ):
            handle, collected = asyncio.run(run())
        self.assertIn("recon#", handle)
        self.assertIn("后台", handle)
        self.assertIn("已收取 1 份报告", collected)
        self.assertIn("侦察完成", collected)
        # 收取后清空
        self.assertEqual(self.bg["ready"], [])
        # 审计链保留：后台路径记录了派遣与后台发起事件
        actions = [str(getattr(e, "action", "")) for e in self.mission.events]
        self.assertIn("dispatch_recon", actions)
        self.assertIn("dispatch_background", actions)

    def test_same_role_busy_rejected_and_hint_fires(self) -> None:
        orchestrator = self._orchestrator()
        dispatch = self._tool(orchestrator, "dispatch_recon")

        async def run() -> None:
            released = asyncio.Event()
            started = asyncio.Event()

            async def slow_expert(*args, **kwargs):
                started.set()
                await released.wait()
                return "慢速侦察报告"

            with patch(
                "agent.Orchestrator.run_expert_reply_with_continuation",
                new=slow_expert,
            ):
                first = _chunk_text(await dispatch.call(focus="A", background=True))
                self.assertIn("recon#", first)
                await asyncio.wait_for(started.wait(), 2)
                busy = _chunk_text(await dispatch.call(focus="B", background=True))
                self.assertIn("正在执行", busy)
                self.assertIn("check_experts", busy)
                released.set()
                # 后台完成 → ready 队列非空 → 主循环窥视通道有提示
                await asyncio.sleep(0.05)
                self.assertTrue(self.bg["ready"])
                self.assertIsNotNone(_fast_pending_report_hint(orchestrator))
                # 收取后提示消失
                check = await orchestrator.toolkit.get_tool("check_experts")
                collected = _chunk_text(await check.call(wait=False))
                self.assertIn("已收取 1 份报告", collected)
                self.assertIsNone(_fast_pending_report_hint(orchestrator))

        asyncio.run(run())

    def test_background_two_roles_parallel_then_collected(self) -> None:
        orchestrator = self._orchestrator()
        recon = self._tool(orchestrator, "dispatch_recon")
        reverse = self._tool(orchestrator, "dispatch_reverse")

        async def run() -> None:
            released = asyncio.Event()

            async def slow_expert(*args, **kwargs):
                await released.wait()
                return "报告"

            with patch(
                "agent.Orchestrator.run_expert_reply_with_continuation",
                new=slow_expert,
            ):
                first = _chunk_text(await recon.call(focus="A", background=True))
                second = _chunk_text(await reverse.call(
                    binary_path="/tmp/bin.elf", objective="B", background=True,
                ))
                self.assertIn("recon#", first)
                self.assertIn("reverse#", second)
                # 两席占满：running=2；同 role 再派被忙碌互斥拒绝
                self.assertEqual(len(self.bg["running"]), 2)
                busy = _chunk_text(await recon.call(focus="C", route="artifact", background=True))
                self.assertIn("正在执行", busy)
                released.set()
                check = await orchestrator.toolkit.get_tool("check_experts")
                collected = _chunk_text(await check.call(wait=True, timeout=5))
                self.assertIn("已收取 2 份报告", collected)

        asyncio.run(run())

    def test_attack_has_no_background_param_recon_does(self) -> None:
        orchestrator = self._orchestrator()
        attack = self._tool(orchestrator, "dispatch_attack")
        recon = self._tool(orchestrator, "dispatch_reverse")
        attack_props = ((getattr(attack, "input_schema", None) or {}).get("properties") or {})
        reverse_props = ((getattr(recon, "input_schema", None) or {}).get("properties") or {})
        self.assertNotIn("background", attack_props)
        self.assertIn("background", reverse_props)

    # ── P6：Brain 顾问 ────────────────────────────────────────────

    def test_consult_brain_absent_without_brain_agent(self) -> None:
        orchestrator = self._orchestrator(brain_agent=None)
        self.assertIsNone(_fetch_tool(orchestrator, "consult_brain"))

    def test_consult_brain_returns_advice_and_audits(self) -> None:
        brain = _expert("Sophia - 战略规划专家")
        orchestrator = self._orchestrator(brain_agent=brain)
        consult = self._tool(orchestrator, "consult_brain")

        async def run() -> str:
            return _chunk_text(await consult.call(
                trigger="计划项失败过半", context_summary="SQL 注入路径受阻",
            ))

        with patch(
            "agent.Orchestrator.run_expert_reply_with_continuation",
            new=AsyncMock(return_value="建议：将计划项 3 改为侧写绕过"),
        ):
            result = asyncio.run(run())
        self.assertIn("[Brain 顾问建议]", result)
        self.assertIn("计划项 3", result)
        self.assertEqual(
            str(getattr(self.mission.events[-1], "action", "")), "brain_consulted",
        )

class BoundedReportTest(unittest.TestCase):
    def test_short_report_untouched(self) -> None:
        self.assertEqual(_bounded_report("短报告"), "短报告")

    def test_long_report_truncated_with_pointer(self) -> None:
        long_text = "A" * (_REPORT_RETURN_LIMIT + 500)
        result = _bounded_report(long_text)
        self.assertTrue(result.startswith("A" * _REPORT_RETURN_LIMIT))
        self.assertIn("已截断", result)
        self.assertIn("Evidence", result)
        self.assertLess(len(result), len(long_text))


# ── 来源: test_orchestrator_dispatch.py — 标准模式的辅助专家派工：按需注册、未知角色可读拒绝。 ──
#    
#    hunt/detect 原本只挂在快速模式，标准模式（Orchestrator）派不到——IR 跑标准
#    模式时这两个专家等于摆设。这里验证 extra_experts 的接线与拒绝话术。

def _test_orchestrator_dispatch__mission() -> MissionState:
    mission = MissionState(target="10.0.0.5", goal="应急研判", authorized=True)
    mission.transition(Phase.RECON, "recon")
    mission.transition(Phase.ANALYSIS, "analysis")
    return mission

def _tool_names(agent) -> set[str]:
    schemas = asyncio.run(agent.toolkit.get_tool_schemas())
    if isinstance(schemas, dict) and "tools" in schemas:
        return {item["function"]["name"] for item in schemas["tools"]}
    return {item["function"]["name"] for item in schemas}

class AuxExpertDispatchTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = MissionStore(Path(self.temp.name) / "mission.json")
        self.mission = _test_orchestrator_dispatch__mission()
        self.stub = SimpleNamespace(name="Hunt - 威胁狩猎分析师")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _build(self, **kwargs):
        defaults = dict(
            model=SimpleNamespace(),
            recon_agent=SimpleNamespace(name="Ethan"),
            attack_agent=SimpleNamespace(name="Mike"),
            reserve_agent=SimpleNamespace(name="Ryan"),
            mission=self.mission,
            store=self.store,
            event_callback=None,
            max_iters=5,
        )
        defaults.update(kwargs)
        return create_orchestrator_agent(**defaults)

    def test_tool_registered_only_when_experts_provided(self) -> None:
        plain = self._build()
        self.assertNotIn("dispatch_expert", _tool_names(plain))

        with_experts = self._build(extra_experts={"hunt": self.stub, "detect": self.stub})
        self.assertIn("dispatch_expert", _tool_names(with_experts))

    def test_unknown_role_returns_available_list(self) -> None:
        agent = self._build(extra_experts={"hunt": self.stub})
        tool = asyncio.run(agent.toolkit.get_tool("dispatch_expert"))
        result = asyncio.run(tool.call(role="nope", objective="看看日志"))
        text = "".join(getattr(block, "text", str(block)) for block in result.content)
        self.assertIn("未启用", text)
        self.assertIn("hunt", text)

    def test_unified_dispatch_task_registered_always(self) -> None:
        """dispatch_task 是统一入口，不依赖 extra_experts 是否存在。"""
        self.assertIn("dispatch_task", _tool_names(self._build()))

    def test_reverse_without_binary_path_rejected(self) -> None:
        agent = self._build()
        tool = asyncio.run(agent.toolkit.get_tool("dispatch_task"))
        result = asyncio.run(tool.call(role="reverse", objective="分析算法"))
        text = "".join(getattr(block, "text", str(block)) for block in result.content)
        self.assertIn("binary_path", text)

    def test_unknown_role_through_unified_entry(self) -> None:
        agent = self._build()
        tool = asyncio.run(agent.toolkit.get_tool("dispatch_task"))
        result = asyncio.run(tool.call(role="nope", objective="x"))
        text = "".join(getattr(block, "text", str(block)) for block in result.content)
        self.assertIn("未知角色", text)

    def test_empty_objective_rejected(self) -> None:
        agent = self._build(extra_experts={"hunt": self.stub})
        tool = asyncio.run(agent.toolkit.get_tool("dispatch_expert"))
        result = asyncio.run(tool.call(role="hunt", objective="  "))
        text = "".join(getattr(block, "text", str(block)) for block in result.content)
        self.assertIn("objective", text)


# ── 来源: test_parallel_experts.py — 快速模式并行/后台专家派工测试 + 技能渐进加载锁定。 ──

def _test_parallel_experts__chunk_text(chunk) -> str:
    content = getattr(chunk, "content", chunk)
    if isinstance(content, str):
        return content
    return "".join(getattr(b, "text", str(b)) for b in content)

def _fake_expert(name: str) -> SimpleNamespace:
    inner = SimpleNamespace(name=name)
    return SimpleNamespace(name=name, get=AsyncMock(return_value=inner))

def _test_parallel_experts__mission() -> MissionState:
    mission = MissionState(target="challenge.zip", goal="获取 Flag", authorized=True)
    mission.transition(Phase.RECON, "fast")
    mission.transition(Phase.ANALYSIS, "fast")
    return mission

class ParallelExpertsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = MissionStore(Path(self.temp.name) / "mission.json")
        self.mission = _test_parallel_experts__mission()
        self.experts = {
            "attack": _fake_expert("Mike - 网络渗透专家"),
            "reverse": _fake_expert("Ryan - 逆向程序专家"),
            "triage": _fake_expert("Iris - 文件分析专家"),
            "recon": _fake_expert("Ethan - 网络侦察专家"),
            "analysis": _fake_expert("Nora - 漏洞研判专家"),
        }

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _captain(self):
        from agent.Captain import create_fast_captain_agent

        captain = create_fast_captain_agent(
            model=SimpleNamespace(),
            experts=self.experts,
            mission=self.mission,
            store=self.store,
            event_callback=None,
            target="127.0.0.1",
            workdir=self.temp.name,
            timeout=5,
            max_iters=15,
        )
        self.bg = captain._lingshu_bg
        return captain

    def _tool(self, captain, name: str):
        return asyncio.run(captain.toolkit.get_tool(name))

    def test_background_spawn_returns_handle_immediately(self) -> None:
        captain = self._captain()
        spawn = self._tool(captain, "spawn_expert")

        async def run() -> str:
            return _test_parallel_experts__chunk_text(await spawn.call(
                role="reverse", objective="逆向分析", background=True,
            ))

        with patch(
            "agent.Captain.run_expert_reply_with_continuation",
            new=AsyncMock(return_value="分析完成"),
        ):
            result = asyncio.run(run())
        self.assertIn("reverse#", result)
        self.assertIn("后台", result)
        # 收尾（否则 tearDown 时任务仍挂起）
        check = self._tool(captain, "check_experts")
        asyncio.run(check.call(wait=True, timeout=5))

    def test_same_role_busy_rejected_other_role_parallel_ok(self) -> None:
        captain = self._captain()
        spawn = self._tool(captain, "spawn_expert")

        async def run() -> None:
            released = asyncio.Event()
            started = asyncio.Event()

            async def slow_expert(*args, **kwargs):
                started.set()
                await released.wait()
                return "慢速报告"

            with patch(
                "agent.Captain.run_expert_reply_with_continuation",
                new=slow_expert,
            ):
                first = _test_parallel_experts__chunk_text(await spawn.call(
                    role="reverse", objective="A", background=True,
                ))
                self.assertIn("reverse#", first)
                await asyncio.wait_for(started.wait(), 2)
                # 同 role 再派（同步或后台）→ 忙碌拒绝
                busy_bg = _test_parallel_experts__chunk_text(await spawn.call(
                    role="reverse", objective="B", background=True,
                ))
                self.assertIn("正在执行", busy_bg)
                busy_sync = _test_parallel_experts__chunk_text(await spawn.call(
                    role="reverse", objective="C",
                ))
                self.assertIn("正在执行", busy_sync)
                # 异 role 可并行
                other = _test_parallel_experts__chunk_text(await spawn.call(
                    role="triage", objective="D", background=True,
                ))
                self.assertIn("triage#", other)
                released.set()

        asyncio.run(run())

    def test_background_concurrency_cap(self) -> None:
        captain = self._captain()
        spawn = self._tool(captain, "spawn_expert")

        async def run() -> None:
            released = asyncio.Event()

            async def slow(*args, **kwargs):
                await released.wait()
                return "r"

            with patch(
                "agent.Captain.run_expert_reply_with_continuation", new=slow,
            ):
                for role, obj in (("reverse", "1"), ("recon", "2")):
                    ok = _test_parallel_experts__chunk_text(await spawn.call(
                        role=role, objective=obj, background=True,
                    ))
                    self.assertIn("后台", ok)
                third = _test_parallel_experts__chunk_text(await spawn.call(
                    role="triage", objective="3", background=True,
                ))
                self.assertIn("并发上限", third)
                released.set()

        asyncio.run(run())

    def test_check_experts_collect_and_clear(self) -> None:
        captain = self._captain()
        spawn = self._tool(captain, "spawn_expert")
        check = self._tool(captain, "check_experts")

        async def run() -> None:
            with patch(
                "agent.Captain.run_expert_reply_with_continuation",
                new=AsyncMock(return_value="报告：flag{bg_ok}"),
            ):
                await spawn.call(role="attack", objective="取 flag", background=True)
                result = _test_parallel_experts__chunk_text(await check.call(wait=True, timeout=5))
            self.assertIn("flag{bg_ok}", result)
            self.assertIn("attack", result)
            # 取走即清空；无运行中无待收 → 提示
            again = _test_parallel_experts__chunk_text(await check.call(wait=False))
            self.assertIn("没有后台专家任务", again)

        asyncio.run(run())
        # 后台路径 flag 提取 + 两条审计事件
        actions = [str(e.action) for e in self.mission.events]
        self.assertIn("expert_dispatched", actions)
        self.assertIn("expert_completed", actions)
        self.assertTrue(any(
            "flag{bg_ok}" in str(f.content) for f in self.mission.facts
        ))

    def test_pending_report_hint(self) -> None:
        self.assertIsNone(_fast_pending_report_hint(SimpleNamespace()))
        self.assertIsNone(
            _fast_pending_report_hint(SimpleNamespace(_lingshu_bg={"ready": []})),
        )
        hint = _fast_pending_report_hint(SimpleNamespace(_lingshu_bg={
            "ready": [{"role": "recon", "objective": "x", "report": "r"}],
        }))
        self.assertIsNotNone(hint)
        self.assertIn("check_experts", hint)
        self.assertIn("1 份", hint)

class ProgressiveSkillsTest(unittest.TestCase):
    """锁定框架原生渐进加载：提示只含索引，正文经 Skill 工具按需读取。"""

    def test_skill_index_only_and_viewer_tool(self) -> None:
        import asyncio as aio

        from agentscope.tool import ToolGroup

        from Tools.tooling import SKILL_INSTRUCTION_TEMPLATE, StrictJSONToolkit

        toolkit = StrictJSONToolkit(tool_groups=[
            ToolGroup(
                name="task_skills", description="题库",
                skills_or_loaders=["Skills/ctf-skills/ctf-web"],
            ),
        ])
        instruction = aio.run(toolkit.get_skill_instructions(["task_skills"]))
        # 索引包含技能名与截断后的描述，不含 references 正文
        self.assertIn("ctf-web", instruction)
        self.assertLess(len(instruction), 2000)
        reference = Path("Skills/ctf-skills/ctf-web/auth-jwt.md")
        if reference.is_file():
            self.assertNotIn(reference.read_text(encoding="utf-8")[:200], instruction)
        # Skill 查看工具在可用集中
        names = {
            schema["function"]["name"]
            for schema in aio.run(toolkit.get_tool_schemas(["task_skills"]))
        }
        self.assertIn("Skill", names)

    def test_description_truncated_in_template(self) -> None:
        from jinja2 import Template

        from Tools.tooling import SKILL_INSTRUCTION_TEMPLATE

        class _Skill:
            name = "long-skill"
            dir = "/skills/long"
            description = "x" * 300

        rendered = Template(SKILL_INSTRUCTION_TEMPLATE).render(
            skills=[_Skill()], skill_viewer="Skill",
        )
        self.assertIn("x" * 240, rendered)
        self.assertNotIn("x" * 241, rendered.replace("…", ""))
        self.assertEqual(rendered.count("…"), 1)


# ── 来源: test_governor.py — governor：派工前置条件的机器可检部分。 ──
#    
#    这些规则此前只写在 ORCHESTRATOR.md 里靠模型自觉。把它们做成纯函数，
#    才能保证"模型跳步也拦得住"，并且可以被未来的常驻 Runner 复用。

def _test_governor__mission(phase: Phase = Phase.ANALYSIS) -> MissionState:
    mission = MissionState(target="10.0.0.5", goal="研判", authorized=True)
    if phase in {Phase.ANALYSIS, Phase.COMPLETED, Phase.FAILED}:
        mission.transition(Phase.RECON, "recon")
        mission.transition(Phase.ANALYSIS, "analysis")
    if phase in {Phase.COMPLETED, Phase.FAILED}:
        mission.transition(phase, "done")
    return mission

class DispatchCheckTest(unittest.TestCase):
    ROLES = ("recon", "attack", "reverse", "hunt", "detect")

    def test_terminal_mission_rejects_all_dispatch(self) -> None:
        for phase in (Phase.COMPLETED, Phase.FAILED):
            reason = governor.check_dispatch(
                _test_governor__mission(phase), "hunt", "查日志", available_roles=self.ROLES,
            )
            self.assertIsNotNone(reason)
            self.assertIn("终态", reason)

    def test_empty_objective_rejected(self) -> None:
        reason = governor.check_dispatch(
            _test_governor__mission(), "hunt", "   ", available_roles=self.ROLES,
        )
        self.assertIn("objective", reason)

    def test_oversized_objective_rejected(self) -> None:
        reason = governor.check_dispatch(
            _test_governor__mission(), "hunt", "x" * (governor.MAX_OBJECTIVE_CHARS + 1),
            available_roles=self.ROLES,
        )
        self.assertIn("过长", reason)

    def test_unknown_role_lists_available(self) -> None:
        reason = governor.check_dispatch(
            _test_governor__mission(), "nope", "看看", available_roles=self.ROLES,
        )
        self.assertIn("未知角色", reason)
        self.assertIn("hunt", reason)

    def test_attack_requires_exploitation_approval(self) -> None:
        mission = _test_governor__mission()
        reason = governor.check_dispatch(
            mission, "attack", "验证注入", available_roles=self.ROLES,
        )
        self.assertIn("审批", reason)

        mission.exploitation_approved = True
        self.assertIsNone(
            governor.check_dispatch(
                mission, "attack", "验证注入", available_roles=self.ROLES,
            ),
        )

    def test_read_only_roles_pass_without_approval(self) -> None:
        for role in ("hunt", "detect", "recon", "reverse"):
            self.assertIsNone(
                governor.check_dispatch(
                    _test_governor__mission(), role, "只看不改", available_roles=self.ROLES,
                ),
                role,
            )

class PlanItemCheckTest(unittest.TestCase):
    def test_empty_id_passes(self) -> None:
        self.assertIsNone(governor.check_plan_item(_test_governor__mission(), ""))

    def test_unknown_id_lists_existing(self) -> None:
        mission = _test_governor__mission()
        mission.plan_items = [{"id": "p1", "status": "pending"}]
        reason = governor.check_plan_item(mission, "p9")
        self.assertIn("不存在", reason)
        self.assertIn("p1", reason)

    def test_completed_item_cannot_be_redispatched(self) -> None:
        mission = _test_governor__mission()
        mission.plan_items = [{"id": "p1", "status": "completed"}]
        reason = governor.check_plan_item(mission, "p1")
        self.assertIn("已完成", reason)

    def test_pending_item_passes(self) -> None:
        mission = _test_governor__mission()
        mission.plan_items = [{"id": "p1", "status": "pending"}]
        self.assertIsNone(governor.check_plan_item(mission, "p1"))


# ── 来源: test_dispatch_fixes.py — M0 修复批回归：派工互斥、共享锁、报告证据化、上下文重置、提示词契约。 ──
#    
#    这些用例对应 2026-11-28 架构复盘查出的六个缺陷——它们都不影响"正常路径"，
#    所以既有 691 个用例全绿也照样存在，必须单独钉住。

def _test_dispatch_fixes__mission() -> MissionState:
    mission = MissionState(target="challenge.zip", goal="获取 Flag", authorized=True)
    mission.transition(Phase.RECON, "fast 分支推进")
    mission.transition(Phase.ANALYSIS, "fast 分支执行")
    return mission

def _test_dispatch_fixes__chunk_text(chunk) -> str:
    content = getattr(chunk, "content", chunk)
    if isinstance(content, str):
        return content
    return "".join(getattr(block, "text", str(block)) for block in content)

def _test_dispatch_fixes__fake_expert(name: str) -> SimpleNamespace:
    expert = SimpleNamespace(name=name)
    return SimpleNamespace(name=name, get=AsyncMock(return_value=expert))

class _CaptainFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = MissionStore(Path(self.temp.name) / "mission.json")
        self.mission = _test_dispatch_fixes__mission()
        self.experts = {
            "attack": _test_dispatch_fixes__fake_expert("Mike - 网络渗透专家"),
            "reverse": _test_dispatch_fixes__fake_expert("Ryan - 逆向程序专家"),
            "triage": _test_dispatch_fixes__fake_expert("Iris - 文件分析专家"),
            "recon": _test_dispatch_fixes__fake_expert("Ethan - 网络侦察专家"),
            "analysis": _test_dispatch_fixes__fake_expert("Nora - 漏洞研判专家"),
        }

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _build(self, **kwargs):
        from agent.Captain import create_fast_captain_agent

        defaults = dict(
            model=SimpleNamespace(),
            experts=self.experts,
            mission=self.mission,
            store=self.store,
            event_callback=None,
            target="127.0.0.1",
            workdir=self.temp.name,
            timeout=5,
            max_iters=15,
        )
        defaults.update(kwargs)
        return create_fast_captain_agent(**defaults)

class SharedInstanceMutexTest(_CaptainFixture):
    """triage 与 recon 可能指向同一个 LazyAgent（只装配单一侦察能力时）。"""

    def test_same_instance_is_mutually_exclusive_across_roles(self) -> None:
        shared = _test_dispatch_fixes__fake_expert("Iris - 文件分析专家")
        experts = dict(self.experts)
        experts["triage"] = shared
        experts["recon"] = shared
        captain = self._build(experts=experts)
        spawn = asyncio.run(captain.toolkit.get_tool("spawn_expert"))

        async def scenario() -> tuple[str, str]:
            gate = asyncio.Event()

            async def slow(*_args, **_kwargs):
                await gate.wait()
                return "报告"

            with patch(
                "agent.Captain.run_expert_reply_with_continuation", new=slow,
            ):
                first = await spawn.call(role="triage", objective="体检附件", background=True)
                second = await spawn.call(role="recon", objective="扫端口", background=True)
                gate.set()
                pending = list(captain._lingshu_bg["running"].values())
                await asyncio.sleep(0)
                for entry in pending:
                    await entry["task"]
            return _test_dispatch_fixes__chunk_text(first), _test_dispatch_fixes__chunk_text(second)

        first, second = asyncio.run(scenario())
        self.assertIn("后台执行", first)
        self.assertIn("同一个 Agent 实例", second)

    def test_distinct_instances_still_parallel(self) -> None:
        captain = self._build()
        spawn = asyncio.run(captain.toolkit.get_tool("spawn_expert"))

        async def scenario() -> tuple[str, str]:
            gate = asyncio.Event()

            async def slow(*_args, **_kwargs):
                await gate.wait()
                return "报告"

            with patch(
                "agent.Captain.run_expert_reply_with_continuation", new=slow,
            ):
                first = await spawn.call(role="triage", objective="体检附件", background=True)
                second = await spawn.call(role="recon", objective="扫端口", background=True)
                gate.set()
                pending = list(captain._lingshu_bg["running"].values())
                await asyncio.sleep(0)
                for entry in pending:
                    await entry["task"]
            return _test_dispatch_fixes__chunk_text(first), _test_dispatch_fixes__chunk_text(second)

        first, second = asyncio.run(scenario())
        self.assertIn("后台执行", first)
        self.assertIn("后台执行", second)

class SharedRoleLockTest(_CaptainFixture):
    def test_analysis_lock_blocks_until_released(self) -> None:
        from agent.Captain import create_fast_captain_agent

        lock = asyncio.Lock()
        captain = create_fast_captain_agent(
            model=SimpleNamespace(),
            experts=self.experts,
            mission=self.mission,
            store=self.store,
            event_callback=None,
            target="127.0.0.1",
            workdir=self.temp.name,
            timeout=5,
            max_iters=15,
            role_locks={"analysis": lock},
        )
        spawn = asyncio.run(captain.toolkit.get_tool("spawn_expert"))

        async def scenario() -> bool:
            async def quick(*_args, **_kwargs):
                return "研判完成"

            await lock.acquire()          # 模拟 Attack/Reserve 内部调用持锁
            try:
                with patch(
                    "agent.Captain.run_expert_reply_with_continuation", new=quick,
                ):
                    task = asyncio.create_task(
                        spawn.call(role="analysis", objective="研判 CVE"),
                    )
                    await asyncio.sleep(0.05)
                    blocked = not task.done()
                return blocked
            finally:
                lock.release()
                await asyncio.sleep(0)

        self.assertTrue(asyncio.run(scenario()), "共享分析锁被占用时不应完成")
        self.assertFalse(lock.locked())

class ReportEvidenceTest(_CaptainFixture):
    def test_report_registers_evidence_and_finding(self) -> None:
        captain = self._build()
        spawn = asyncio.run(captain.toolkit.get_tool("spawn_expert"))
        with patch(
            "agent.Captain.run_expert_reply_with_continuation",
            new=AsyncMock(return_value="http://10.0.0.5:8080/admin [200] [登录页] [nginx 1.24]"),
        ):
            asyncio.run(spawn.call(role="recon", objective="扫 10.0.0.5"))

        sources = [record.source for record in self.mission.evidence_records]
        self.assertIn("fast:recon", sources, "fast 报告必须落证据")
        self.assertTrue(self.mission.findings, "fast 报告必须进 findings 时间线")
        self.assertTrue(
            any(asset["host"] == "10.0.0.5" for asset in
                [a.__dict__ if hasattr(a, "__dict__") else a for a in self.mission.assets]),
            "侦察报告中的资产应确定性入台账",
        )
        self.assertGreaterEqual(self.mission.checkpoint_seq, 1, "报告后应写检查点")

class ResetExpertContextTest(unittest.TestCase):
    def test_unmaterialized_lazy_agent_reports_success(self) -> None:
        lazy = LazyAgent("Iris", lambda: SimpleNamespace())
        self.assertTrue(reset_expert_context(lazy))

    def test_materialized_lazy_agent_context_is_cleared(self) -> None:
        state = SimpleNamespace(summary="旧摘要", context=[{"role": "user"}])
        inner = SimpleNamespace(state=state)
        lazy = LazyAgent("Iris", lambda: inner)
        # 直接置位已物化缓存：简化桩不是 Agent，走 get() 会被类型校验拒绝。
        lazy._agent = inner

        self.assertTrue(reset_expert_context(lazy))
        self.assertEqual(state.summary, "")
        self.assertEqual(state.context, [])

class PromptContractTest(unittest.TestCase):
    """提示词里写的工具名必须与注册名一致——此前模型照提示词调用会撞空。"""

    def setUp(self) -> None:
        path = Path(__file__).resolve().parent.parent / "agent" / "Prompt" / "FAST_CAPTAIN.md"
        self.prompt = path.read_text(encoding="utf-8")

    def test_uses_registered_completion_tool_name(self) -> None:
        self.assertIn("fast_complete_mission", self.prompt)
        self.assertIsNone(
            re.search(r"(?<!fast_)complete_mission", self.prompt),
            "提示词不能出现未注册的 complete_mission",
        )

    def test_uses_registered_flag_submit_tool_name(self) -> None:
        self.assertIn("`submit_flag`", self.prompt)
        self.assertIsNone(
            re.search(r"(?<!_)submit_nss_flag", self.prompt),
            "提示词不能出现未注册的 submit_nss_flag",
        )

    def test_no_blanket_one_expert_per_turn_rule(self) -> None:
        self.assertNotIn("每轮最多派一位专家；专家报告未回来前不做其他派工", self.prompt)
