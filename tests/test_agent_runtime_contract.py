"""Agent 运行时契约与上下文预算（合并自 4 个历史测试文件）。

本文件由分批测试整合生成：各组用例保持原样，仅合并 import 与顶层命名，
重名符号以 `<来源模块>__<原名>` 前缀区分。
"""
from __future__ import annotations

from LLM.model import GatewayChatModel
from Tools.tooling import reset_expert_context
from agent.Analysis import create_analysis_agent
from agent.Brain import create_brain_agent
from agent.Orchestrator import (
    _REPORT_RETURN_LIMIT,
    _bounded_report,
    report_return_limit,
)
from agent.Orchestrator import COMPRESSION_SUMMARY_FIELDS
from agent.Recon import create_artifact_triage_agent
from agent.Summary import create_summary_agent
from agent.context import (
    CONTEXT_TIER_CLOUD,
    CONTEXT_TIER_LOCAL,
    TOOL_RESULT_LIMIT,
    TOOL_RESULT_LIMIT_CLOUD_CAP,
    build_agent_context_config,
    context_tier_scale,
)
from agent.context import (
    SUMMARY_SCHEMA,
    SUMMARY_TEMPLATE,
    build_agent_context_config,
)
from agent.context import (
    TRIGGER_RATIO,
    RESERVE_RATIO,
    TOOL_RESULT_LIMIT,
    build_agent_context_config,
    build_role_agent_state,
)
from agentscope.agent import Agent, ContextConfig
from agentscope.credential import OpenAICredential
from agentscope.message import AssistantMsg, ToolResultBlock
from agentscope.model import OpenAIChatModel
from agentscope.workspace import LocalWorkspace
from main import _knowledge_caps
from pathlib import Path
from pydantic import SecretStr
from types import SimpleNamespace
from unittest.mock import patch
import agentscope
import json
import tempfile
import unittest


# ── 来源: test_agent_context.py — 阶段 3 测试：内部 Agent 的 Offloader / ContextConfig / 角色会话状态接线。 ──

def _model() -> OpenAIChatModel:
    return OpenAIChatModel(
        model="test",
        credential=OpenAICredential(api_key=SecretStr("test")),
    )

class ContextConfigContractTest(unittest.TestCase):
    def test_plan_locked_ratios(self) -> None:
        cfg = build_agent_context_config()
        self.assertEqual(cfg.trigger_ratio, TRIGGER_RATIO)
        self.assertEqual(cfg.reserve_ratio, RESERVE_RATIO)
        self.assertEqual(cfg.tool_result_limit, TOOL_RESULT_LIMIT)

    def test_summary_schema_preserves_resume_semantics(self) -> None:
        cfg = build_agent_context_config()
        schema = cfg.summary_schema
        props = schema["properties"]
        for key in (
            "authorized_scope",
            "approval_status",
            "plan_items",
            "evidence_paths",
            "failed_fingerprints",
            "flag_submission",
            "next_action",
        ):
            self.assertIn(key, props, f"摘要 Schema 缺少 {key}")

class RoleStateTest(unittest.TestCase):
    def test_role_session_id_is_deterministic(self) -> None:
        state = build_role_agent_state("sess-1", "brain")
        self.assertEqual(state.session_id, "sess-1-brain")
        state2 = build_role_agent_state("sess-1", "recon")
        self.assertEqual(state2.session_id, "sess-1-recon")

    def test_roles_are_partitioned(self) -> None:
        brain = build_role_agent_state("m1", "brain")
        recon = build_role_agent_state("m1", "recon")
        self.assertNotEqual(brain.session_id, recon.session_id)

class AgentOffloaderWiringTest(unittest.IsolatedAsyncioTestCase):
    async def _workspace(self):
        from agentscope.workspace import LocalWorkspace

        workdir = Path(tempfile.mkdtemp(prefix="lingshu-wire-"))
        ws = LocalWorkspace(workdir=str(workdir))
        await ws.initialize()
        return ws, workdir

    async def test_brain_receives_offloader_and_role_state(self) -> None:
        ws, workdir = await self._workspace()
        try:
            agent = create_brain_agent(
                _model(),
                offloader=ws,
                context_config=build_agent_context_config(),
                state=build_role_agent_state("sess-9", "brain"),
            )
            self.assertIs(agent.offloader, ws)
            self.assertIsNotNone(agent.context_config)
            self.assertEqual(agent.state.session_id, "sess-9-brain")
        finally:
            await ws.close()

    async def test_analysis_wired(self) -> None:
        ws, workdir = await self._workspace()
        try:
            agent = create_analysis_agent(
                _model(),
                offloader=ws,
                context_config=build_agent_context_config(),
                state=build_role_agent_state("sess-9", "analysis"),
            )
            self.assertIs(agent.offloader, ws)
            self.assertEqual(agent.state.session_id, "sess-9-analysis")
        finally:
            await ws.close()

    async def test_triage_receives_artifact_root(self) -> None:
        ws, workdir = await self._workspace()
        try:
            agent = create_artifact_triage_agent(
                _model(),
                workdir=workdir,
                project_dir=workdir,
                timeout=30,
                offloader=ws,
                context_config=build_agent_context_config(),
                state=build_role_agent_state("sess-9", "recon"),
                artifact_root=workdir,
            )
            self.assertIs(agent.offloader, ws)
            self.assertEqual(agent.state.session_id, "sess-9-recon")
            # scoped_shell 工具已绑定 artifact_root（通过 toolkit 内的 FunctionTool）
            from agentscope.tool import Toolkit

            self.assertIsInstance(agent.toolkit, Toolkit)
            self.assertIsNotNone(
                await agent.toolkit.get_tool("scoped_shell"),
                "triage 必须持有 scoped_shell 工具",
            )
        finally:
            await ws.close()

    async def test_summary_wired(self) -> None:
        ws, workdir = await self._workspace()
        try:
            agent = create_summary_agent(
                _model(),
                offloader=ws,
                context_config=build_agent_context_config(),
                state=build_role_agent_state("sess-9", "summary"),
            )
            self.assertIs(agent.offloader, ws)
            self.assertEqual(agent.state.session_id, "sess-9-summary")
        finally:
            await ws.close()

    async def test_offload_writes_to_role_partition(self) -> None:
        from agentscope.message import AssistantMsg

        ws, workdir = await self._workspace()
        try:
            agent = create_brain_agent(
                _model(),
                offloader=ws,
                context_config=build_agent_context_config(),
                state=build_role_agent_state("m42", "brain"),
            )
            # 直接通过 offloader 验证角色分区写入
            await ws.offload_context(
                agent.state.session_id,
                [AssistantMsg(name="brain", content="计划")],
            )
            jsonl = workdir / "sessions" / "m42-brain" / "context.jsonl"
            self.assertTrue(jsonl.is_file())
        finally:
            await ws.close()


# ── 来源: test_agentscope_260_contract.py — AgentScope 2.0.6 契约测试：升级后必须保持的 API 与行为。 ──
#    
#    覆盖计划第 1 阶段验收项：
#    - 依赖测试：2.0.6 导入、LocalWorkspace 初始化、Offloader 与 ContextConfig 契约。

EXPECTED_VERSION = "2.0.6"

class VersionContractTest(unittest.TestCase):
    def test_agentscope_version_is_pinned_to_260(self) -> None:
        self.assertEqual(agentscope.__version__, EXPECTED_VERSION)

    def test_workspace_extra_is_installed(self) -> None:
        from agentscope.workspace import (  # noqa: F401
            BubblewrapWorkspace,
            DockerWorkspace,
            LocalWorkspace,
            WorkspaceBase,
        )

class _test_agentscope_260_contract__ContextConfigContractTest(unittest.TestCase):
    def test_context_config_fields_match_plan_contract(self) -> None:
        fields = set(ContextConfig.model_fields.keys())
        self.assertIn("trigger_ratio", fields)
        self.assertIn("reserve_ratio", fields)
        self.assertIn("tool_result_limit", fields)
        self.assertIn("summary_schema", fields)

    def test_plan_ratios_are_accepted(self) -> None:
        cfg = ContextConfig(
            trigger_ratio=0.75,
            reserve_ratio=0.12,
            tool_result_limit=4000,
        )
        self.assertEqual(cfg.trigger_ratio, 0.75)
        self.assertEqual(cfg.reserve_ratio, 0.12)
        self.assertEqual(cfg.tool_result_limit, 4000)

    def test_custom_summary_schema_is_accepted(self) -> None:
        schema = {
            "type": "object",
            "properties": {
                "authorized_scope": {"type": "array"},
                "approval_status": {"type": "string"},
                "evidence_paths": {"type": "array"},
                "next_action": {"type": "string"},
            },
        }
        cfg = ContextConfig(summary_schema=schema)
        self.assertEqual(cfg.summary_schema, schema)

    def test_trigger_ratio_upper_bound_0_9_rejects_too_high(self) -> None:
        with self.assertRaises(Exception):
            ContextConfig(trigger_ratio=0.95)

class LocalWorkspaceContractTest(unittest.IsolatedAsyncioTestCase):
    async def _make_workspace(self) -> tuple[LocalWorkspace, Path]:
        workdir = Path(tempfile.mkdtemp(prefix="lingshu-contract-"))
        ws = LocalWorkspace(workdir=str(workdir))
        await ws.initialize()
        return ws, workdir

    async def test_initialize_creates_workdir_and_lazy_layout(self) -> None:
        """2.0.6 的 LocalWorkspace.initialize() 只建 workdir；会话子目录在
        offload 时惰性创建。契约：workdir 必须存在且可写。"""
        ws, workdir = await self._make_workspace()
        try:
            self.assertTrue(workdir.is_dir())
            # 惰性布局：尚未 offload 时不要求 sessions/ 存在
            await ws.offload_context(
                "probe",
                [AssistantMsg(name="probe", content="x")],
            )
            self.assertTrue((workdir / "sessions").is_dir())
            self.assertTrue((workdir / "skills").is_dir())
        finally:
            await ws.close()

    async def test_offload_context_writes_jsonl(self) -> None:
        ws, workdir = await self._make_workspace()
        try:
            msgs = [AssistantMsg(name="brain", content="摘要内容")]
            ref = await ws.offload_context("mission-1-brain", msgs)
            jsonl = workdir / "sessions" / "mission-1-brain" / "context.jsonl"
            self.assertTrue(jsonl.is_file(), f"未生成 context.jsonl: {ref}")
            line = json.loads(jsonl.read_text(encoding="utf-8").strip().splitlines()[-1])
            blocks = line["content"]
            self.assertIsInstance(blocks, list)
            texts = [b.get("text", "") for b in blocks if b.get("type") == "text"]
            self.assertIn("摘要内容", texts)
        finally:
            await ws.close()

    async def test_offload_tool_result_writes_file_and_returns_reference(self) -> None:
        ws, workdir = await self._make_workspace()
        try:
            block = ToolResultBlock(
                id="call-1",
                name="scoped_shell",
                output="x" * 5000,
            )
            ref = await ws.offload_tool_result("mission-1-recon", block)
            # 2.0.6 返回宿主绝对路径；灵枢服务层负责将其转为相对引用。
            # 契约：路径必须指向 workdir 内的实际文件。
            self.assertTrue(Path(ref).is_file(), f"offload 文件不存在: {ref}")
            self.assertTrue(Path(ref).resolve().is_relative_to(workdir.resolve()))
            self.assertEqual(Path(ref).read_text(encoding="utf-8"), "x" * 5000)
        finally:
            await ws.close()

    async def test_offloaded_sessions_are_partitioned(self) -> None:
        ws, workdir = await self._make_workspace()
        try:
            await ws.offload_context(
                "mission-1-brain",
                [AssistantMsg(name="brain", content="A")],
            )
            await ws.offload_context(
                "mission-1-recon",
                [AssistantMsg(name="recon", content="B")],
            )
            brain_dir = workdir / "sessions" / "mission-1-brain"
            recon_dir = workdir / "sessions" / "mission-1-recon"
            self.assertTrue(brain_dir.is_dir())
            self.assertTrue(recon_dir.is_dir())
            self.assertNotIn(
                "mission-1-recon",
                [p.name for p in brain_dir.iterdir()],
            )
        finally:
            await ws.close()

class AgentOffloaderContractTest(unittest.IsolatedAsyncioTestCase):
    async def test_agent_accepts_offloader_and_context_config(self) -> None:
        """Agent 构造签名必须能接收 Workspace 作为 offloader + ContextConfig。"""
        from agentscope.credential import OpenAICredential
        from agentscope.model import OpenAIChatModel
        from pydantic import SecretStr

        model = OpenAIChatModel(
            model="test",
            credential=OpenAICredential(api_key=SecretStr("test")),
        )
        workdir = Path(tempfile.mkdtemp(prefix="lingshu-agent-"))
        ws = LocalWorkspace(workdir=str(workdir))
        await ws.initialize()
        try:
            agent = Agent(
                name="brain",
                system_prompt="你是一个测试 Agent。",
                model=model,
                offloader=ws,
                context_config=ContextConfig(
                    trigger_ratio=0.75,
                    reserve_ratio=0.12,
                    tool_result_limit=4000,
                ),
            )
            self.assertIs(agent.offloader, ws)
            self.assertIsNotNone(agent.context_config)
        finally:
            await ws.close()


# ── 来源: test_context_tiering.py — 上下文预算端点分档（2026-11-15 一刀切排查）回归测试。 ──
#    
#    覆盖三项：①tool_result_limit / 报告回灌上限分档；②派遣窗口分档；
#    ③RAG 注入量分档。默认（本地/未指定）行为与分档前完全一致。

def _registry(base_url: str) -> list[dict]:
    return [{
        "provider": "openai-compatible",
        "base_url": base_url,
        "models": [{"name": "demo", "enabled": True, "settings": {}}],
    }]

class RegistryEndpointTierTest(unittest.TestCase):
    """core.model_registry.provider_endpoint_is_local 属地探测。"""

    def test_private_endpoint_is_local(self) -> None:
        from core.model_registry import provider_endpoint_is_local

        with patch("core.model_registry.list_llm_providers",
                   return_value=_registry("http://127.0.0.1:8081")):
            self.assertTrue(
                provider_endpoint_is_local("openai-compatible", "demo"))

    def test_public_endpoint_is_cloud(self) -> None:
        from core.model_registry import provider_endpoint_is_local

        with patch("core.model_registry.list_llm_providers",
                   return_value=_registry("https://api.deepseek.com")):
            self.assertFalse(
                provider_endpoint_is_local("openai-compatible", "demo"))

    def test_probe_failure_falls_back_to_local(self) -> None:
        from core.model_registry import provider_endpoint_is_local

        with patch("core.model_registry.list_llm_providers",
                   side_effect=RuntimeError("boom")):
            self.assertTrue(
                provider_endpoint_is_local("openai-compatible", "demo"))

class ContextTierScaleTest(unittest.TestCase):
    """context_tier_scale 系数与 tool_result_limit 分档。"""

    def test_scale_values(self) -> None:
        self.assertEqual(context_tier_scale(is_local=True), CONTEXT_TIER_LOCAL)
        self.assertEqual(context_tier_scale(is_local=False), CONTEXT_TIER_CLOUD)
        self.assertEqual(CONTEXT_TIER_LOCAL, 1.0)
        self.assertEqual(CONTEXT_TIER_CLOUD, 4.0)

    def test_provider_based_scale_detection(self) -> None:
        with patch("core.model_registry.provider_endpoint_is_local",
                   return_value=False):
            self.assertEqual(
                context_tier_scale(
                    provider="openai-compatible", model_name="demo"),
                CONTEXT_TIER_CLOUD,
            )

    def test_default_role_config_unchanged_for_local(self) -> None:
        # 默认调用（本地/未指定）保持既有契约，不破坏旧行为
        cfg = build_agent_context_config()
        self.assertEqual(cfg.tool_result_limit, TOOL_RESULT_LIMIT)

    def test_cloud_scales_tool_result_limit(self) -> None:
        cfg = build_agent_context_config("attack", tier_scale=CONTEXT_TIER_CLOUD)
        # 2600 × 4 = 10400 est-token
        self.assertEqual(cfg.tool_result_limit, 10400)

    def test_cloud_tool_limit_capped(self) -> None:
        # 默认档 4000 × 4 = 16000 → 触顶 12000
        cfg = build_agent_context_config(tier_scale=CONTEXT_TIER_CLOUD)
        self.assertEqual(cfg.tool_result_limit, TOOL_RESULT_LIMIT_CLOUD_CAP)

    def test_ratios_not_tiered(self) -> None:
        local = build_agent_context_config("attack")
        cloud = build_agent_context_config("attack", tier_scale=CONTEXT_TIER_CLOUD)
        self.assertEqual(local.trigger_ratio, cloud.trigger_ratio)
        self.assertEqual(local.reserve_ratio, cloud.reserve_ratio)

class ReportReturnLimitTest(unittest.TestCase):
    """报告回灌上限分档（本地 3000 不变，云端 ×4 cap 12000）。"""

    def test_local_limit_unchanged(self) -> None:
        self.assertEqual(report_return_limit(1.0), _REPORT_RETURN_LIMIT)
        self.assertEqual(report_return_limit(0.5), _REPORT_RETURN_LIMIT)

    def test_cloud_limit_scaled_and_capped(self) -> None:
        self.assertEqual(report_return_limit(CONTEXT_TIER_CLOUD), 12_000)
        self.assertEqual(report_return_limit(99.0), 12_000)

    def test_bounded_report_default_and_scaled(self) -> None:
        long_report = "x" * 8_000
        # 默认（本地）：截断 + 尾注
        cut = _bounded_report(long_report)
        self.assertIn("已截断", cut)
        self.assertLess(len(cut), 3_500)
        # 云端档：8000 字符不截
        kept = _bounded_report(long_report, limit=report_return_limit(CONTEXT_TIER_CLOUD))
        self.assertEqual(kept, long_report)

    def test_short_report_never_annotated(self) -> None:
        out = _bounded_report("短报告", limit=500)
        self.assertEqual(out, "短报告")

class KnowledgeCapsTest(unittest.TestCase):
    """RAG 注入量分档（_knowledge_caps）。"""

    def test_local_caps_match_defaults(self) -> None:
        caps = _knowledge_caps(1.0)
        self.assertEqual(caps, {
            "fetch_k": 8, "context_k": 4,
            "max_item_chars": 800, "max_context_chars": 3600,
        })

    def test_cloud_caps_scaled_with_fetch_cap(self) -> None:
        caps = _knowledge_caps(CONTEXT_TIER_CLOUD)
        self.assertEqual(caps, {
            "fetch_k": 10,  # 检索层 min(k,10) 封顶
            "context_k": 16,
            "max_item_chars": 3_200,
            "max_context_chars": 14_400,
        })


# ── 来源: test_compression_resilience.py — 上下文压缩自愈回归（61aebfeb / a89f9761 复盘）。 ──
#    
#    根因：agent/context.py 自定义 SUMMARY_SCHEMA 但未替换 summary_template，
#    框架默认模板引用 {task_overview} 等字段——任何 agent 触发压缩时
#    format(**res.content) 必然 KeyError，专家回复死亡并被误判为协议错误。

def _content_from_schema(schema: dict) -> dict:
    """按 schema required+properties 构造一份合法内容。"""
    content: dict = {}
    for name in schema.get("required") or []:
        prop = (schema.get("properties") or {}).get(name) or {}
        prop_type = prop.get("type")
        if prop_type == "array":
            content[name] = ["x"]
        elif prop_type == "object":
            content[name] = {"k": "v"}
        else:
            content[name] = "x"
    return content

class TestSummaryTemplateAlignment(unittest.TestCase):
    """模板与 Schema 字段必须对齐：压缩渲染不得再抛 KeyError。"""

    def test_template_formats_with_schema_fields(self):
        content = _content_from_schema(SUMMARY_SCHEMA)
        rendered = SUMMARY_TEMPLATE.format(**content)
        self.assertIn("x", rendered)
        self.assertIn("Authorized Scope", rendered)

    def test_template_mentions_every_required_field(self):
        for name in SUMMARY_SCHEMA["required"]:
            self.assertIn("{" + name + "}", SUMMARY_TEMPLATE)

    def test_context_config_carries_custom_template(self):
        for role in ("attack", "orchestrator", "recon", ""):
            config = build_agent_context_config(role)
            self.assertEqual(config.summary_template, SUMMARY_TEMPLATE)
            self.assertEqual(config.summary_schema, SUMMARY_SCHEMA)

    def test_compression_fields_cover_both_schemas(self):
        # 默认 SummarySchema 五字段 + 本项目 SUMMARY_SCHEMA 七字段
        for name in (
            "task_overview", "current_state", "important_discoveries",
            "next_steps", "context_to_preserve",
        ):
            self.assertIn(name, COMPRESSION_SUMMARY_FIELDS)
        for name in SUMMARY_SCHEMA["required"]:
            self.assertIn(name, COMPRESSION_SUMMARY_FIELDS)

class TestStructuredOutputBackfill(unittest.TestCase):
    """本地小模型结构化输出缺字段时按 schema 回填空值。"""

    SCHEMA = {
        "type": "object",
        "properties": {
            "note": {"type": "string"},
            "items": {"type": "array"},
            "meta": {"type": "object"},
        },
        "required": ["note", "items", "meta"],
    }

    def test_backfill_missing_fields_by_type(self):
        content = {"note": "x"}
        filled = GatewayChatModel._backfill_structured_fields(content, self.SCHEMA)
        self.assertEqual(filled, 2)
        self.assertEqual(content["items"], [])
        self.assertEqual(content["meta"], {})

    def test_backfill_noop_when_complete(self):
        content = _content_from_schema(self.SCHEMA)
        self.assertEqual(
            GatewayChatModel._backfill_structured_fields(content, self.SCHEMA), 0)

    def test_backfill_rejects_non_dict_content(self):
        self.assertEqual(
            GatewayChatModel._backfill_structured_fields(None, self.SCHEMA), 0)

    def test_backfill_supports_pydantic_schema(self):
        from pydantic import BaseModel

        class Demo(BaseModel):
            name: str
            tags: list

        content: dict = {}
        GatewayChatModel._backfill_structured_fields(content, Demo)
        self.assertEqual(content, {"name": "", "tags": []})

class TestResetExpertContext(unittest.TestCase):
    """压缩失败后的专家上下文自愈重置。"""

    def test_reset_clears_summary_and_context(self):
        state = SimpleNamespace(summary="旧的压缩摘要", context=[1, 2, 3])
        agent = SimpleNamespace(name="Ryan", state=state)
        self.assertTrue(reset_expert_context(agent))
        self.assertEqual(state.summary, "")
        self.assertEqual(state.context, [])

    def test_reset_tolerates_missing_state(self):
        self.assertFalse(reset_expert_context(SimpleNamespace(name="x")))

    def test_reset_tolerates_readonly_state(self):
        class Frozen:
            name = "frozen"

            @property
            def state(self):
                raise RuntimeError("readonly")

        self.assertFalse(reset_expert_context(Frozen()))
