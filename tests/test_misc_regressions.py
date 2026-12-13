"""杂项回归（合并自 11 个历史测试文件）。

本文件由分批测试整合生成：各组用例保持原样，仅合并 import 与顶层命名，
重名符号以 `<来源模块>__<原名>` 前缀区分。
"""
from __future__ import annotations

from LLM import model as model_factory
from LLM.failover import (
    FailoverChatModel,
    _is_tripable,
    _record_failure,
    _record_success,
    breaker_open,
    build_chain_keys,
)
from Tools.KnowledgeBase import RAGService, build_retrieval_request
from Tools.ScopeRegistry import ScopeRegistry
from Tools.fingerprint import (
    MAX_ACTION_RETRIES,
    compute_action_fingerprint,
    error_type,
    mark_plan_item_blocked,
    should_meltdown,
)
from Tools.tooling import ToolResultAccumulator, stream_agent_reply
from Tools.tooling import _validate_scoped_command
from agent.Captain import create_fast_captain_agent
from agent.Orchestrator import create_orchestrator_agent
from agentscope.event import (
    ToolCallDeltaEvent,
    ToolCallEndEvent,
    ToolCallStartEvent,
    ToolResultEndEvent,
    ToolResultStartEvent,
    ToolResultTextDeltaEvent,
)
from agentscope.message import Msg
from agentscope.message import Msg, TextBlock, ToolResultState
from agentscope.model import ChatResponse, ChatUsage
from agentscope.state import AgentState
from core import auth
from core import token_usage as tu
from core.TaskState import FactRecord, MissionState, MissionStore, Phase
from core.TaskState import MissionState
from core.TaskState import MissionState, MissionStore, Phase
from core.api_workspace import read_artifact_text
from core.session_events import PERSIST_EVENT_TYPES, message_operation
from core.workspace_service import WorkspaceService
from main import _extract_declared_network_targets, _read_taskbook_text
from main import _save_agent_state_snapshot
from main import _split_authorization_sources
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from unittest.mock import patch
import api as api_module
import ast
import asyncio
import json
import re
import tempfile
import unittest


# ── 来源: test_record_call_sites.py — 锁定 MissionState.record() 调用契约：details 为 **kwargs，禁止位置传参。 ──
#    
#    498e11b4 复盘：``mission.record("Orchestrator", "evt", {...})`` 以位置传 dict 会
#    TypeError（takes 3 positional arguments but 4 were given）。异常从 dispatch_attack
#    后处理段逃逸后 attempt 卡 running 态，同签名重派被 Action Dedup 的 already_running
#    永久阻断，任务无法推进直至被取消。本测试用 AST 扫描锁定两层契约：
#    1. TaskState.record 的 details 必须保持 **kwargs（keyword-only）；
#    2. 全库 mission.record 调用点位置参数不得超过 2 个（actor, action）。

ROOT = Path(__file__).resolve().parent.parent

def _iter_target_files():
    yield ROOT / "main.py"
    yield ROOT / "api.py"
    for folder in ("agent", "core", "Tools"):
        yield from sorted((ROOT / folder).glob("*.py"))

class RecordCallContractTest(unittest.TestCase):
    def test_record_signature_keeps_details_keyword_only(self):
        tree = ast.parse(
            (ROOT / "core" / "TaskState.py").read_text(encoding="utf-8"),
        )
        records = [
            node for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == "record"
        ]
        self.assertTrue(records, "core/TaskState.py 中未找到 record 定义")
        for node in records:
            self.assertIsNotNone(
                node.args.kwarg,
                "record 的 details 必须保持 **kwargs（keyword-only），"
                "否则位置传参 dict 的历史调用会静默变更语义",
            )
            self.assertLessEqual(
                len(node.args.args), 3,
                "record 位置参数应为 (self, actor, action)，详情一律走 **details",
            )

    def test_no_positional_details_in_mission_record_calls(self):
        offenders: list[str] = []
        for path in _iter_target_files():
            if not path.is_file():
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if not (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "record"
                ):
                    continue
                receiver = ast.unparse(node.func.value)
                if "mission" not in receiver:
                    continue
                # record(actor, action, **details) -> 调用方最多 2 个位置参数
                if len(node.args) > 2:
                    offenders.append(f"{path.name}:{node.lineno}")
        self.assertFalse(
            offenders,
            "以下 mission.record() 调用把详情按位置传入（会触发 "
            "'takes 3 positional arguments but 4 were given'，使派遣 attempt 卡 "
            "running 态并被 Action Dedup 阻断），必须改为 **{...} 关键字展开："
            + ", ".join(offenders),
        )


# ── 来源: test_taskbook_parsing.py — 任务书多格式解析与旧状态兼容测试。 ──

class TaskbookParsingTest(unittest.TestCase):
    def test_network_targets_from_markdown_report(self) -> None:
        report = "**目标服务器**：`10.8.128.122`\n**所在网段**：`10.8.128.0/24`"
        self.assertIn("10.8.128.122", _extract_declared_network_targets(report))

    def test_markdown_and_html(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            md = root / "task.md"
            md.write_text("# 渗透测试\n目标：10.8.128.122\n", encoding="utf-8")
            self.assertIn("10.8.128.122", _read_taskbook_text(md))
            html = root / "task.html"
            html.write_text("<h1>授权测试</h1><script>ignore()</script><p>10.8.128.123</p>", encoding="utf-8")
            parsed = _read_taskbook_text(html)
            self.assertIn("授权测试", parsed)
            self.assertNotIn("ignore", parsed)

    def test_xlsx_and_pptx(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            from openpyxl import Workbook
            workbook = Workbook()
            workbook.active["A1"] = "目标服务器"
            workbook.active["B1"] = "10.8.128.124"
            xlsx = root / "task.xlsx"
            workbook.save(xlsx)
            self.assertIn("10.8.128.124", _read_taskbook_text(xlsx))

            from pptx import Presentation
            from pptx.util import Inches
            presentation = Presentation()
            slide = presentation.slides.add_slide(presentation.slide_layouts[6])
            box = slide.shapes.add_textbox(Inches(1), Inches(1), Inches(5), Inches(1))
            box.text = "授权测试 10.8.128.125"
            pptx = root / "task.pptx"
            presentation.save(pptx)
            self.assertIn("10.8.128.125", _read_taskbook_text(pptx))


# ── 来源: test_onboarding.py — 首次登录引导：onboarded 列迁移、标记接口与认证负载的回归测试。 ──

class OnboardingTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.db_patch = patch.object(auth, "DB_PATH", Path(self.temp.name) / "users.db")
        self.db_patch.start()
        auth.init_db()
        conn = auth.get_db()
        try:
            conn.execute(
                "INSERT INTO users (username, password_hash) VALUES ('u1', 'x')",
            )
            conn.commit()
            self.user_id = conn.execute(
                "SELECT id FROM users WHERE username='u1'",
            ).fetchone()["id"]
        finally:
            conn.close()

    def tearDown(self) -> None:
        self.db_patch.stop()
        self.temp.cleanup()

    def test_column_migration_and_default(self) -> None:
        conn = auth.get_db()
        try:
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(users)")}
            row = conn.execute(
                "SELECT onboarded FROM users WHERE id = ?", (self.user_id,),
            ).fetchone()
        finally:
            conn.close()
        self.assertIn("onboarded", columns)
        self.assertEqual(row["onboarded"], 0)

    def test_mark_onboarded_idempotent(self) -> None:
        auth.mark_onboarded(self.user_id)
        auth.mark_onboarded(self.user_id)  # 幂等
        conn = auth.get_db()
        try:
            row = conn.execute(
                "SELECT onboarded FROM users WHERE id = ?", (self.user_id,),
            ).fetchone()
        finally:
            conn.close()
        self.assertEqual(row["onboarded"], 1)

    def test_current_user_payload_carries_onboarded(self) -> None:
        user = auth.get_user_by_username("u1")
        self.assertIsNotNone(user)
        self.assertIn("onboarded", user)
        self.assertFalse(user["onboarded"])
        auth.mark_onboarded(self.user_id)
        user = auth.get_user_by_username("u1")
        self.assertTrue(user["onboarded"])


# ── 来源: test_fingerprint.py — 循环收敛测试：动作指纹、错误类型累计、熔断阈值、计划项 interrupted。 ──
#    
#    覆盖计划验收项：
#    - 循环测试：相同连接拒绝或相同 Payload 第三次被熔断，有新证据时允许新动作。

class FingerprintTest(unittest.TestCase):
    def test_same_action_same_fingerprint(self) -> None:
        fp1 = compute_action_fingerprint(
            "dispatch_attack", "10.0.0.1:80",
            {"target_info": "Apache 2.4.49", "objective": "验证 CVE-2021-41773"},
            "验证 RCE", 3,
        )
        fp2 = compute_action_fingerprint(
            "dispatch_attack", "10.0.0.1:80",
            {"target_info": "Apache 2.4.49", "objective": "验证 CVE-2021-41773"},
            "验证 RCE", 3,
        )
        self.assertEqual(fp1, fp2)

    def test_equivalent_params_same_fingerprint(self) -> None:
        """规范化参数：键顺序不同但内容等价 → 同一指纹。"""
        fp1 = compute_action_fingerprint(
            "t", "h", {"a": 1, "b": 2}, "obj", 1,
        )
        fp2 = compute_action_fingerprint(
            "t", "h", {"b": 2, "a": 1}, "obj", 1,
        )
        self.assertEqual(fp1, fp2)

    def test_different_objective_or_target_changes_fingerprint(self) -> None:
        base = compute_action_fingerprint("t", "10.0.0.1", {}, "obj", 1)
        other_obj = compute_action_fingerprint("t", "10.0.0.1", {}, "改写后的措辞", 1)
        other_target = compute_action_fingerprint("t", "10.0.0.2", {}, "obj", 1)
        self.assertNotEqual(base, other_obj)
        self.assertNotEqual(base, other_target)

    def test_new_evidence_version_allows_new_action(self) -> None:
        """有新增证据（evidence_version 变化）→ 新指纹，允许新动作。"""
        fp1 = compute_action_fingerprint("t", "h", {}, "obj", 1)
        fp2 = compute_action_fingerprint("t", "h", {}, "obj", 2)
        self.assertNotEqual(fp1, fp2)

class ErrorTypeTest(unittest.TestCase):
    def test_deterministic_errors_identified(self) -> None:
        self.assertEqual(error_type("Connection refused to 10.0.0.1:80"), "connection_refused")
        self.assertEqual(error_type("命令超时 timeout after 300s"), "timeout")
        self.assertEqual(error_type("HTTP 404 Not Found"), "http_404")
        self.assertEqual(error_type("403 Forbidden"), "http_403")
        self.assertEqual(error_type("flag 错误 wrong flag"), "invalid_flag")
        self.assertEqual(error_type("authentication failed"), "auth_failed")

    def test_no_match_returns_none(self) -> None:
        self.assertIsNone(error_type("扫描完成，端口 80 开放"))
        self.assertIsNone(error_type(""))

class MeltdownTest(unittest.TestCase):
    def test_threshold_is_max_retries(self) -> None:
        fp = "fp1"
        counters = {fp: MAX_ACTION_RETRIES}
        self.assertTrue(should_meltdown(counters, fp))
        counters = {fp: MAX_ACTION_RETRIES - 1}
        self.assertFalse(should_meltdown(counters, fp))

    def test_third_failure_meltdown(self) -> None:
        """相同动作+相同错误：第 3 次调用前熔断（实际只执行 2 次）。"""
        fp = "fp-conn-refused"
        counters: dict[str, int] = {}
        # 第 1 次执行前（计数 0）→ 允许；失败后计数 1
        self.assertFalse(should_meltdown(counters, fp))
        counters[fp] = 1
        # 第 2 次执行前（计数 1）→ 允许；失败后计数 2
        self.assertFalse(should_meltdown(counters, fp))
        counters[fp] = 2
        # 第 3 次执行前（计数 2）→ 熔断
        self.assertTrue(should_meltdown(counters, fp))

    def test_mark_plan_item_interrupted(self) -> None:
        mission = MissionState(target="t", goal="g", authorized=True)
        mission.plan_items.append(
            {"id": "p1", "content": "验证漏洞", "phase": "exploitation",
             "status": "in_progress", "evidence": "", "origin": "orchestrator"},
        )
        marked = mark_plan_item_blocked(mission, "fp-x", "第三次熔断")
        self.assertEqual(marked, "p1")
        self.assertEqual(mission.plan_items[0]["status"], "interrupted")
        self.assertIn("interrupt_reason", mission.plan_items[0])
        # 审计记录熔断事件
        self.assertTrue(any(e.action == "plan_item_meltdown" for e in mission.events))


# ── 来源: test_rag_decision_chain.py — RAG 决策链的纯代码级契约测试，不访问 Embedding 或外部目标。 ──

class RetrievalRequestTest(unittest.TestCase):
    def test_clear_simple_task_does_not_retrieve(self) -> None:
        mission = MissionState("example", "确认服务信息", True)
        mission.complexity = "simple"
        mission.phase = Phase.ANALYSIS
        mission.category_decision = {
            "primary": "web", "secondary": [], "confidence": 0.95,
        }
        mission.facts = [
            FactRecord("f1", "已确认 HTTP 服务", "Recon"),
            FactRecord("f2", "已确认服务版本", "Recon"),
        ]

        request = build_retrieval_request(
            mission, consumer="Brain", focus="制定下一步计划",
        )

        self.assertFalse(request["needed"])
        self.assertNotIn("完整历史", request["query"])

    def test_complex_sparse_task_retrieves_and_query_is_bounded(self) -> None:
        mission = MissionState("example", "分析未知归档中的技术路线", True)
        mission.complexity = "complex"
        mission.category_decision = {
            "primary": "unknown", "secondary": ["reverse"], "confidence": 0.4,
        }

        request = build_retrieval_request(
            mission, consumer="Brain", focus="根据首轮 Recon 补齐知识缺口",
        )

        self.assertTrue(request["needed"])
        self.assertIn("知识缺口", request["query"])
        self.assertLess(len(request["query"]), 3000)

    def test_same_state_and_focus_share_cache_key_between_consumers(self) -> None:
        mission = MissionState("example", "分析 CVE-2021-41773", True)
        mission.category_decision = {
            "primary": "web", "secondary": [], "confidence": 0.9,
        }
        brain = build_retrieval_request(
            mission, consumer="Brain", focus="CVE-2021-41773 验证条件",
        )
        attack = build_retrieval_request(
            mission, consumer="Attack", focus="CVE-2021-41773 验证条件",
        )
        self.assertEqual(brain["cache_key"], attack["cache_key"])

    def test_knowledge_context_round_trips_without_becoming_fact(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            store = MissionStore(Path(temporary) / "mission.json")
            mission = MissionState("example", "分析任务", True)
            mission.knowledge_context = {
                "status": "ready", "query": "当前知识缺口", "context": "[K1] 参考",
                "sources": ["one.md"], "cache_key": "abc",
            }
            store.save(mission)
            loaded = store.load()

        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.knowledge_context["context"], "[K1] 参考")
        self.assertEqual(loaded.facts, [])
        self.assertEqual(loaded.evidence_records, [])

class RetrievalFilteringTest(unittest.IsolatedAsyncioTestCase):
    async def test_filter_dedup_and_context_limits(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            service = RAGService(Path(temporary))

            async def fake_search(query: str, top_k: int = 5):
                del query, top_k
                duplicate = "A" * 1000
                return [
                    {"score": 0.91, "source": "one.md", "snippet": duplicate},
                    {"score": 0.90, "source": "copy.md", "snippet": duplicate},
                    {"score": 0.10, "source": "noise.md", "snippet": "低相关噪声"},
                    {"score": 0.80, "source": "two.md", "snippet": "有效参考二"},
                ]

            service.search = fake_search  # type: ignore[method-assign]
            result = await service.retrieve_context(
                "query", context_k=3, max_item_chars=100, max_context_chars=220,
            )

        self.assertEqual(result["result_count"], 4)
        self.assertEqual(result["filtered_count"], 2)
        self.assertLessEqual(len(result["context"]), 220)
        self.assertEqual(result["sources"], ["one.md", "two.md"])


# ── 来源: test_token_usage.py — Token 用量统计回归：存储聚合 + 模型实例钩子（非流式/流式路径）。 ──

def _usage(inp: int, out: int) -> ChatUsage:
    return ChatUsage(input_tokens=inp, output_tokens=out, time=0.0)

class _FakeModel:
    """模拟 ChatModelBase 的两种返回形态（await 后 ChatResponse/生成器）。"""

    def __init__(self, *, stream_usage=(11, 7), plain_usage=(5, 3)) -> None:
        self.model = "fake-model"
        self.stream_usage = stream_usage
        self.plain_usage = plain_usage

    async def __call__(self, *args, stream: bool = True, **kwargs):
        if stream:
            async def gen():
                yield ChatResponse(content=[], is_last=False)
                yield ChatResponse(
                    content=[], is_last=True,
                    usage=_usage(*self.stream_usage),
                )
            return gen()
        return ChatResponse(
            content=[], is_last=True, usage=_usage(*self.plain_usage),
        )

class TokenUsageTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.db_patch = patch.object(auth, "DB_PATH", Path(self.temp.name) / "users.db")
        self.db_patch.start()
        auth.init_db()
        # token_usage 模块的 record/summary 直接调用 auth.get_db（函数引用），
        # auth.DB_PATH patch 后 get_db 已指向临时库，无需额外处理。
        tu._init_table()
        # 重置 hook 的失败告警标记，避免用例间串扰
        model_factory._USAGE_WRITE_FAILED["warned"] = False
        # 造两个用户供平台视图 JOIN
        conn = auth.get_db()
        try:
            for name in ("u1", "u2"):
                conn.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, 'x')",
                    (name,),
                )
            conn.commit()
            self.user1, self.user2 = [
                row["id"] for row in conn.execute(
                    "SELECT id FROM users WHERE username IN ('u1','u2') ORDER BY id",
                )
            ]
        finally:
            conn.close()

    def tearDown(self) -> None:
        self.db_patch.stop()
        self.temp.cleanup()

class TokenUsageStorageTest(TokenUsageTestBase):
    def test_table_idempotent_and_zero_rows_skipped(self) -> None:
        tu._init_table()  # 幂等
        tu.record_token_usage(
            user_id=self.user1, session_id="s1", role="main",
            provider="我的DeepSeek", model_name="glm-5.3",
            input_tokens=0, output_tokens=0,
        )
        self.assertEqual(tu.user_usage_summary(self.user1, days=0)["calls"], 0)

    def test_user_summary_aggregates(self) -> None:
        tu.record_token_usage(
            user_id=self.user1, session_id="s1", role="main",
            provider="我的DeepSeek", model_name="glm-5.3", input_tokens=100, output_tokens=50,
        )
        tu.record_token_usage(
            user_id=self.user1, session_id="s1", role="attack",
            provider="我的DeepSeek", model_name="glm-5.3", input_tokens=30, output_tokens=20,
        )
        tu.record_token_usage(
            user_id=self.user1, session_id="s2", role="vision",
            provider="平台视觉", model_name="vision-x", input_tokens=10, output_tokens=5,
        )
        tu.record_token_usage(  # 其他用户不串
            user_id=self.user2, session_id="s3", role="main",
            provider="p2", model_name="m2", input_tokens=999, output_tokens=999,
        )
        summary = tu.user_usage_summary(self.user1, days=0)
        self.assertEqual(summary["calls"], 3)
        self.assertEqual(summary["input_tokens"], 140)
        self.assertEqual(summary["output_tokens"], 75)
        self.assertEqual(summary["by_provider"][0]["key"], "我的DeepSeek")
        sessions = {row["key"]: row["calls"] for row in summary["by_session"]}
        self.assertEqual(sessions, {"s1": 2, "s2": 1})

    def test_platform_summary_groups_by_user_with_cli_bucket(self) -> None:
        tu.record_token_usage(
            user_id=self.user1, session_id="", role="main",
            provider="我的DeepSeek", model_name="glm-5.3", input_tokens=100, output_tokens=50,
        )
        tu.record_token_usage(  # CLI（user_id=None）
            user_id=None, session_id="", role="main",
            provider="CLI配置", model_name="qwen3", input_tokens=10, output_tokens=5,
        )
        platform = tu.platform_usage_summary(days=0)
        self.assertEqual(platform["calls"], 2)
        self.assertEqual(platform["input_tokens"], 110)
        buckets = {row["key"]: row for row in platform["by_user"]}
        self.assertIn("u1", buckets)
        self.assertIn("本地 CLI", buckets)
        self.assertEqual(buckets["本地 CLI"]["user_id"], 0)

class UsageHookTest(TokenUsageTestBase):
    def test_hook_subclass_preserves_instance(self) -> None:
        original = _FakeModel()
        tracked = model_factory.enable_usage_tracking(original, "测试配置", "fake-model")
        self.assertIs(tracked, original)
        self.assertIsInstance(tracked, _FakeModel)  # 子类继承原类
        self.assertEqual(tracked.model, "fake-model")
        # 二次 enable 幂等（不重复包一层类）
        again = model_factory.enable_usage_tracking(tracked, "x", "y")
        self.assertIs(again, tracked)
        self.assertIs(type(again), type(tracked))

    def test_hook_records_stream_and_plain_paths(self) -> None:
        model = model_factory.enable_usage_tracking(_FakeModel(), "测试配置", "fake-model")

        async def run() -> None:
            # 未设置归属上下文：不记录
            result = await model(stream=False)
            self.assertEqual(result.usage.input_tokens, 5)
            async for _ in await model():
                pass
            await asyncio.sleep(0.05)
            self.assertEqual(tu.user_usage_summary(self.user1, days=0)["calls"], 0)
            # 设置上下文后：非流式 + 流式各记一行（异步落库）
            model_factory.set_usage_context(model, self.user1, "sess-1", "main")
            await model(stream=False)
            async for _ in await model():
                pass
            await asyncio.sleep(0.15)
            summary = tu.user_usage_summary(self.user1, days=0)
            self.assertEqual(summary["calls"], 2)
            self.assertEqual(summary["input_tokens"], 16)
            self.assertEqual(summary["output_tokens"], 10)
            self.assertEqual(summary["by_provider"][0]["key"], "测试配置")

        asyncio.run(run())

    def test_hook_survives_write_failure(self) -> None:
        model = model_factory.enable_usage_tracking(_FakeModel(), "测试配置", "fake-model")
        model_factory.set_usage_context(model, self.user1, "sess-1", "main")

        async def run() -> None:
            with patch.object(
                tu, "record_token_usage", side_effect=RuntimeError("db down"),
            ):
                result = await model(stream=False)  # 不应抛错
            self.assertEqual(result.usage.input_tokens, 5)

        asyncio.run(run())

    def test_cli_context_records_null_user(self) -> None:
        model = model_factory.enable_usage_tracking(_FakeModel(), "CLI配置", "fake-model")
        model_factory.set_usage_context(model, None, "", "main")

        async def run() -> None:
            await model(stream=False)
            await asyncio.sleep(0.1)

        asyncio.run(run())
        platform = tu.platform_usage_summary(days=0)
        self.assertEqual(platform["calls"], 1)
        self.assertEqual(platform["by_user"][0]["key"], "本地 CLI")


# ── 来源: test_tool_result_stream.py — 工具输出内联：ToolResult 流累积、SSE 事件、持久化映射、文本产物预览。 ──
#    
#    背景：AgentScope 2.0.6 的 ToolCallEndEvent 不携带工具输出，真正的结果走
#    ToolResultStart/TextDelta/DataDelta/End 事件。此前 tooling 只消费到
#    ToolCallEnd，Web 控制台的“工具结果”永远为空，用户只能去任务产物里下载
#    stdout.txt。这里钉住新的捕获链路。

class ToolResultAccumulatorTest(unittest.TestCase):
    def test_accumulates_text_and_reports_total_chars(self) -> None:
        acc = ToolResultAccumulator()
        acc.start("call-1", "scoped_shell")
        acc.add_text("call-1", "line1\n")
        acc.add_text("call-1", "line2\n")
        payload = acc.finish("call-1", state=ToolResultState.SUCCESS)
        self.assertEqual(payload["tool_name"], "scoped_shell")
        self.assertEqual(payload["output"], "line1\nline2\n")
        self.assertEqual(payload["output_chars"], 12)
        self.assertFalse(payload["truncated"])
        self.assertEqual(payload["state"], "success")

    def test_truncates_display_but_tracks_full_length(self) -> None:
        acc = ToolResultAccumulator(max_chars=5)
        acc.start("call-2", "scoped_shell")
        acc.add_text("call-2", "abcdefghij")
        payload = acc.finish("call-2")
        # 头 2 + 尾 3：中间用省略标记连接，尾部保留 returncode/stderr 所在
        self.assertTrue(payload["output"].startswith("ab"))
        self.assertTrue(payload["output"].endswith("hij"))
        self.assertIn("5 字符已省略", payload["output"])
        self.assertEqual(payload["output_chars"], 10)
        self.assertEqual(payload["omitted_chars"], 5)
        self.assertTrue(payload["truncated"])

    def test_keeps_tail_when_output_streams_in_deltas(self) -> None:
        acc = ToolResultAccumulator(max_chars=10)
        acc.start("call-6", "scoped_shell")
        for part in ("01234", "56789", "abcde", "FGHIJ"):
            acc.add_text("call-6", part)
        payload = acc.finish("call-6")
        self.assertTrue(payload["output"].startswith("01234"))
        self.assertTrue(payload["output"].endswith("FGHIJ"))
        self.assertEqual(payload["output_chars"], 20)

    def test_finish_without_text_still_reports_state(self) -> None:
        acc = ToolResultAccumulator()
        payload = acc.finish("call-3", state=ToolResultState.DENIED)
        self.assertEqual(payload["output"], "")
        self.assertEqual(payload["output_chars"], 0)
        self.assertEqual(payload["state"], "denied")

    def test_flush_marks_interrupted_and_clears(self) -> None:
        acc = ToolResultAccumulator()
        acc.start("call-4", "scoped_shell")
        acc.add_text("call-4", "partial output")
        pending = acc.flush()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["state"], "interrupted")
        self.assertEqual(pending[0]["output"], "partial output")
        self.assertEqual(acc.flush(), [])

    def test_ignores_empty_ids_and_deltas(self) -> None:
        acc = ToolResultAccumulator()
        acc.start("", "x")
        acc.add_text("", "ignored")
        acc.add_text("call-5", "")
        self.assertIsNone(acc.finish(""))
        self.assertEqual(acc.flush(), [])

class FakeResultAgent:
    """按 AgentScope 顺序回放一次带工具结果的 ReAct 片段。"""

    name = "Tester"

    def __init__(self, result_text: str = "uid=0(root)\n") -> None:
        self.result_text = result_text

    async def reply_stream(self, inputs=None, yield_final_msg=False):  # noqa: ANN001
        del inputs, yield_final_msg
        yield ToolCallStartEvent(
            reply_id="r1", tool_call_id="call-9", tool_call_name="scoped_shell",
        )
        yield ToolCallDeltaEvent(
            reply_id="r1", tool_call_id="call-9", delta='{"command": "id"}',
        )
        yield ToolCallEndEvent(reply_id="r1", tool_call_id="call-9")
        yield ToolResultStartEvent(
            reply_id="r1", tool_call_id="call-9", tool_call_name="scoped_shell",
        )
        yield ToolResultTextDeltaEvent(
            reply_id="r1", tool_call_id="call-9", delta=self.result_text,
        )
        yield ToolResultEndEvent(
            reply_id="r1", tool_call_id="call-9", state=ToolResultState.SUCCESS,
        )
        yield Msg(
            name="Tester",
            content=[TextBlock(text="执行完成")],
            role="assistant",
        )

class StreamWiringTest(unittest.TestCase):
    def test_stream_emits_tool_result_with_output(self) -> None:
        events: list[tuple[str, dict]] = []
        agent = FakeResultAgent()

        async def run() -> Msg:
            return await stream_agent_reply(
                agent, on_event=lambda kind, **payload: events.append((kind, payload)),
            )

        asyncio.run(run())
        result_events = [payload for kind, payload in events if kind == "tool_result"]
        self.assertEqual(len(result_events), 1)
        payload = result_events[0]
        self.assertEqual(payload["tool_call_id"], "call-9")
        self.assertEqual(payload["tool_name"], "scoped_shell")
        self.assertIn("uid=0(root)", payload["output"])
        self.assertEqual(payload["state"], "success")
        self.assertFalse(payload["truncated"])
        # tool_call_end 仍然存在，供旧前端/审计使用
        self.assertTrue(any(kind == "tool_call_end" for kind, _ in events))

class PersistenceMappingTest(unittest.TestCase):
    def test_tool_result_is_persisted_as_json(self) -> None:
        self.assertIn("tool_result", PERSIST_EVENT_TYPES)
        operation = message_operation("sess-1", "tool_result", {
            "agent": "Mike",
            "tool_call_id": "call-9",
            "tool_name": "scoped_shell",
            "output": "uid=0(root)\n",
            "output_chars": 12,
            "truncated": False,
            "state": "success",
        })
        self.assertIsNotNone(operation)
        self.assertEqual(operation["event_type"], "tool_result")
        self.assertEqual(operation["role"], "agent")
        data = json.loads(operation["content"])
        self.assertEqual(data["tool_call_id"], "call-9")
        self.assertEqual(data["output"], "uid=0(root)\n")
        self.assertFalse(data["truncated"])

class ArtifactTextPreviewTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.svc = WorkspaceService(Path(self.temp.name))
        self.ws = self.svc.workspace_dir(1, "sess-text")
        self.rel = "artifacts/recon/tool-0001/stdout.txt"
        (self.ws / "artifacts" / "recon" / "tool-0001").mkdir(parents=True)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_reads_text_and_reports_size(self) -> None:
        (self.ws / self.rel).write_text("hello\nworld\n", encoding="utf-8")
        payload = read_artifact_text(self.svc, 1, "sess-text", self.rel)
        self.assertEqual(payload["text"], "hello\nworld\n")
        self.assertEqual(payload["size"], 12)
        self.assertFalse(payload["truncated"])
        self.assertFalse(payload["binary"])

    def test_truncates_at_max_bytes(self) -> None:
        (self.ws / self.rel).write_text("0123456789", encoding="utf-8")
        payload = read_artifact_text(
            self.svc, 1, "sess-text", self.rel, max_bytes=4,
        )
        self.assertEqual(payload["text"], "0123")
        self.assertEqual(payload["size"], 10)
        self.assertTrue(payload["truncated"])

    def test_binary_detected_by_nul(self) -> None:
        (self.ws / self.rel).write_bytes(b"bin\x00ary")
        payload = read_artifact_text(self.svc, 1, "sess-text", self.rel)
        self.assertTrue(payload["binary"])
        self.assertEqual(payload["text"], "")

    def test_missing_and_escape(self) -> None:
        with self.assertRaises(FileNotFoundError):
            read_artifact_text(
                self.svc, 1, "sess-text", "artifacts/recon/tool-0001/none.txt",
            )
        with self.assertRaises(PermissionError):
            read_artifact_text(self.svc, 1, "sess-text", "../../../etc/passwd")


# ── 来源: test_post_mission_qa.py — 终态后追问（QA）功能测试。 ──
#    
#    覆盖：AgentState 快照序列化往返（main._save_agent_state_snapshot）、
#    两个调度者工厂的 qa_readonly 工具面、view_evidence 只读工具、
#    素材简报 _build_qa_brief、终态判定与问答入口（受理/409 互斥）。

def _expert(name: str) -> SimpleNamespace:
    return SimpleNamespace(name=name)

def _mission() -> MissionState:
    mission = MissionState(
        target="127.0.0.1", goal="对授权目标完成渗透测试评估", authorized=True,
    )
    mission.transition(Phase.RECON, "test")
    mission.transition(Phase.ANALYSIS, "test")
    mission.transition(Phase.EXPLOITATION, "test")
    mission.flag = "flag{test_1234}"
    mission.success = True
    return mission

def _fetch_tool(agent, name: str):
    try:
        return asyncio.run(agent.toolkit.get_tool(name))
    except Exception:
        return None

def _chunk_text(chunk) -> str:
    content = getattr(chunk, "content", chunk)
    if isinstance(content, str):
        return content
    return "".join(getattr(b, "text", str(b)) for b in content)

class AgentStateSnapshotTest(unittest.TestCase):
    def test_roundtrip_via_main_helper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = AgentState(session_id="m-orchestrator")
            state.context.append(
                Msg(
                    name="user", role="user",
                    content=[{"type": "text", "text": "flag 是怎么得出的？"}],
                ),
            )
            agent = SimpleNamespace(state=state)
            _save_agent_state_snapshot(tmp, "orchestrator", agent)
            path = Path(tmp) / "mission" / "agent_state-orchestrator.json"
            self.assertTrue(path.is_file())
            restored = AgentState.model_validate_json(
                path.read_text(encoding="utf-8"),
            )
            self.assertEqual(
                restored.session_id, "m-orchestrator",
            )
            self.assertEqual(len(restored.context), 1)

    def test_missing_state_is_silent_noop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _save_agent_state_snapshot(tmp, "orchestrator", SimpleNamespace())
            _save_agent_state_snapshot(None, "orchestrator", None)
            self.assertFalse(
                (Path(tmp) / "mission" / "agent_state-orchestrator.json").exists(),
            )

class OrchestratorQaReadonlyTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = MissionStore(Path(self.temp.name) / "mission.json")
        self.mission = _mission()
        evidence = self.mission.add_evidence(
            "Mike - Web 渗透专家", "attack_report",
            "SQL 注入验证成功，从 information_schema 泄露管理员口令哈希，"
            "解密后登录后台在配置页读取 flag{test_1234}。",
            confidence=0.9,
        )
        self.mission.add_fact(
            "Attack 报告中发现待验证 Flag/关键凭据候选：flag{test_1234}",
            "Mike - Web 渗透专家", [evidence.id], confidence=0.85,
        )
        self.mission.add_attack_step("SQL 注入获取后台权限", "验证成功")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _agent(self):
        return create_orchestrator_agent(
            model=SimpleNamespace(),
            recon_agent=_expert("Ethan - 网络侦察专家"),
            attack_agent=_expert("Mike - Web 渗透专家"),
            reserve_agent=_expert("Ryan - 逆向程序专家"),
            mission=self.mission,
            store=self.store,
            event_callback=None,
            max_iters=4,
            qa_readonly=True,
        )

    def test_qa_tool_surface_is_readonly(self) -> None:
        agent = self._agent()
        for name in (
            "dispatch_recon", "dispatch_attack", "dispatch_reverse",
            "complete_mission", "manage_hypothesis",
            "request_exploitation_approval",
        ):
            self.assertIsNone(_fetch_tool(agent, name), name)
        for name in ("view_mission_state", "view_evidence", "ListPlan"):
            self.assertIsNotNone(_fetch_tool(agent, name), name)

    def test_view_evidence_returns_full_text(self) -> None:
        agent = self._agent()
        tool = asyncio.run(agent.toolkit.get_tool("view_evidence"))
        result = _chunk_text(asyncio.run(tool.call(keyword="flag")))
        self.assertIn("flag{test_1234}", result)
        self.assertIn("证据", result)
        # 关键词过滤不命中时给出提示
        miss = _chunk_text(asyncio.run(tool.call(keyword="不存在的关键词xyz")))
        self.assertIn("无匹配证据", miss)

    def test_normal_mode_keeps_dispatch_tools(self) -> None:
        agent = create_orchestrator_agent(
            model=SimpleNamespace(),
            recon_agent=_expert("Ethan - 网络侦察专家"),
            attack_agent=_expert("Mike - Web 渗透专家"),
            reserve_agent=_expert("Ryan - 逆向程序专家"),
            mission=self.mission,
            store=self.store,
            event_callback=None,
            max_iters=4,
        )
        self.assertIsNotNone(_fetch_tool(agent, "dispatch_attack"))

class CaptainQaReadonlyTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = MissionStore(Path(self.temp.name) / "mission.json")
        self.mission = _mission()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_qa_tool_surface_empty(self) -> None:
        agent = create_fast_captain_agent(
            model=SimpleNamespace(), experts={}, mission=self.mission,
            store=self.store, event_callback=None, target="127.0.0.1",
            workdir=self.temp.name, timeout=5, max_iters=4, qa_readonly=True,
        )
        for name in (
            "spawn_expert", "check_experts", "fast_complete_mission",
            "scoped_shell", "submit_flag",
        ):
            self.assertIsNone(_fetch_tool(agent, name), name)

    def test_normal_mode_keeps_spawn(self) -> None:
        agent = create_fast_captain_agent(
            model=SimpleNamespace(), experts={}, mission=self.mission,
            store=self.store, event_callback=None, target="127.0.0.1",
            workdir=self.temp.name, timeout=5, max_iters=4,
        )
        self.assertIsNotNone(_fetch_tool(agent, "spawn_expert"))

class QaBriefTest(unittest.TestCase):
    def test_brief_contains_evidence_and_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = MissionStore(Path(tmp) / "mission.json")
            mission = _mission()
            evidence = mission.add_evidence(
                "Mike - Web 渗透专家", "attack_report", "注入获得 flag{test_1234}",
                confidence=0.9,
            )
            mission.add_fact("发现 flag 候选", "attack", [evidence.id])
            mission.add_attack_step("SQL 注入", "成功")
            brief = api_module._build_qa_brief(mission)
        self.assertIn("flag{test_1234}", brief)
        self.assertIn("证据原文", brief)
        self.assertIn("攻击步骤", brief)

class StartPostMissionQaTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        api_module._terminal_contexts.clear()

    def tearDown(self) -> None:
        api_module._terminal_contexts.clear()
        self.temp.cleanup()

    def test_terminal_check(self) -> None:
        session_id = "qa-term-session"
        with patch.object(
            api_module.session_store, "get_session",
            return_value={"id": session_id, "status": "completed"},
        ):
            self.assertTrue(asyncio.run(api_module._is_terminal_session(session_id)))
        with patch.object(
            api_module.session_store, "get_session",
            return_value={"id": session_id, "status": "active"},
        ):
            self.assertFalse(asyncio.run(api_module._is_terminal_session(session_id)))

    def test_accept_and_user_message_persisted(self) -> None:
        session_id = "qa-accept-session"
        written: list[dict] = []

        async def fake_write(session_id_arg, role, content, event_type, agent_name):
            written.append({
                "role": role, "content": content,
                "event_type": event_type, "agent": agent_name,
            })
            return len(written)

        with patch.object(
            api_module.session_store, "get_session",
            return_value={"id": session_id, "status": "completed"},
        ), patch.object(
            api_module, "_write_session_message", new=fake_write,
        ), patch.object(
            api_module, "_run_post_mission_qa", new=AsyncMock(return_value=None),
        ):
            result = asyncio.run(api_module._start_post_mission_qa(
                session_id, "怎么拿到 flag 的", {"id": 1},
            ))
            self.assertEqual(result["status"], "qa_accepted")
            ctx = api_module._terminal_contexts[session_id]
            self.assertIsNotNone(ctx.qa_task)
            asyncio.run(ctx.qa_task)
        self.assertEqual(written[0]["role"], "user")
        self.assertEqual(written[0]["event_type"], "user_message")
        self.assertIn("flag", written[0]["content"])

    def test_busy_conflict_rejected_with_409(self) -> None:
        session_id = "qa-busy-session"

        async def run() -> None:
            # 直接构造一个带未完成 qa_task 的终态上下文（互斥检查先于落库）
            ctx = api_module.SessionContext(
                session_id=session_id, user_id=1, input_queue=asyncio.Queue(),
            )
            ctx.qa_task = asyncio.get_running_loop().create_future()  # 永不完成
            api_module._terminal_contexts[session_id] = ctx
            await api_module._start_post_mission_qa(session_id, "再问一次", {"id": 1})

        with self.assertRaises(Exception) as ctx_manager:
            asyncio.run(run())
        self.assertIn("409", str(ctx_manager.exception))

class RunPostMissionQaEndToEndTest(unittest.TestCase):
    """回归锁定：QA runner 必须以同步方式调用会话回调。

    _make_session_callback 返回同步函数；此前误写 await callback(...)
    触发 "'NoneType' object can't be awaited"。本用例以最小 mock 跑通
    完整 runner（含真实 callback、事件发布与落库提交路径）。
    """

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.session_id = "qa-runner-session"
        api_module._terminal_contexts.clear()
        # 准备权威任务 JSON（MissionStore.for_session 读取处）
        base_dir = Path(self.temp.name) / "sessions"
        base_dir.mkdir(parents=True)
        store = MissionStore.for_session(self.session_id, base_dir=base_dir)
        self._original_sessions_dir = api_module._sessions_dir
        api_module._sessions_dir = base_dir
        self._submitted: list[list[dict]] = []

        async def fake_submit(operations, wait=False):
            self._submitted.append(list(operations))
            return len(self._submitted)

        def fake_queue(operations):
            self._submitted.append(list(operations))
            return True

        def fake_fallback(operations):
            self._submitted.append(list(operations))

        self._patches = [
            patch.object(
                api_module, "ps",
                SimpleNamespace(
                    submit=fake_submit,
                    queue_persistence_operations=fake_queue,
                    fallback_direct_write=fake_fallback,
                ),
            ),
            patch.object(api_module, "create_model", return_value=SimpleNamespace()),
            patch.object(
                api_module, "set_usage_context", return_value=None,
            ),
            patch.object(
                api_module, "get_workspace_service",
                return_value=SimpleNamespace(
                    mission_dir=lambda *a: Path(self.temp.name) / "mission",
                    workspace_dir=lambda *a: Path(self.temp.name) / "ws",
                    get=AsyncMock(return_value=SimpleNamespace()),
                    pin=AsyncMock(return_value=None),
                    unpin=AsyncMock(return_value=None),
                    close_one=AsyncMock(return_value=None),
                ),
            ),
            patch.object(
                api_module, "run_interruptible_agent_reply",
                new=AsyncMock(return_value=SimpleNamespace(
                    get_text_content=lambda: "Flag 由 SQL 注入获得，见证据 1。",
                )),
            ),
        ]
        self._store = store
        self._mission = _mission()
        self._mission.add_evidence(
            "attack", "attack_report", "注入取得 flag{t}", confidence=0.9,
        )
        store.save(self._mission)

    def tearDown(self) -> None:
        for p in self._patches:
            p.stop()
        api_module._sessions_dir = self._original_sessions_dir
        api_module._terminal_contexts.clear()
        self.temp.cleanup()

    def test_runner_completes_with_sync_callback_and_persists_reply(self) -> None:
        # 流式路径：mock 的 reply 经 on_event 推送 text_start/delta/end
        #（与真实 stream_agent_reply 同形），runner 不得再补发 message 兜底。
        async def streaming_reply(agent, inputs, prefix="", on_event=None):
            if on_event is not None:
                on_event("text_start", agent="Alex")
                on_event("text_delta", delta="Flag 由 SQL 注入获得，见证据 1。", agent="Alex")
                on_event("text_end", full_text="Flag 由 SQL 注入获得，见证据 1。", agent="Alex")
            return SimpleNamespace(
                get_text_content=lambda: "Flag 由 SQL 注入获得，见证据 1。",
            )

        self._patches[-1].stop()
        self._patches[-1] = patch.object(
            api_module, "run_interruptible_agent_reply", new=streaming_reply,
        )
        for p in self._patches:
            p.start()
        asyncio.run(api_module._run_post_mission_qa(
            self.session_id, "flag 是怎么得出的？", 1,
        ))
        flat = [op for batch in self._submitted for op in batch]
        # 兜底 message 的判定：event_type == "message" 且含回复正文
        #（text_start/text_end 的落库 event_type 是 text_*，不算兜底）
        message_dups = [
            op for op in flat
            if op.get("type") == "message" and op.get("event_type") == "message"
            and "SQL 注入" in str(op.get("content"))
        ]
        # 流式已推送（text_end 全文落库），不得再有 message 兜底 → 只出现一次
        self.assertEqual(len(message_dups), 0, flat)

    def test_runner_falls_back_to_message_when_stream_empty(self) -> None:
        # 非流式路径：on_event 从未收到文本 → 兜底 message 必须补发一次
        for p in self._patches:
            p.start()
        asyncio.run(api_module._run_post_mission_qa(
            self.session_id, "flag 是怎么得出的？", 1,
        ))
        flat = [op for batch in self._submitted for op in batch]
        reply_ops = [
            op for op in flat
            if op.get("type") == "message" and "SQL 注入" in str(op.get("content"))
        ]
        self.assertEqual(len(reply_ops), 1)
        self.assertEqual(reply_ops[0]["role"], "agent")
        self.assertIn("Alex", reply_ops[0]["agent_name"])


# ── 来源: test_scope_registry_resume.py — 恢复会话后原始目标仍保留在 scoped_shell 授权范围的回归测试。 ──

class ScopeRegistryResumeTest(unittest.TestCase):
    def test_original_target_is_allowed_even_without_legacy_snapshot(self) -> None:
        _validate_scoped_command(
            "nmap -Pn 10.8.128.122", "10.8.128.122", ScopeRegistry(),
        )

    def test_original_target_is_allowed_after_restore(self) -> None:
        registry = ScopeRegistry()
        registry.add_base_target("10.8.128.122")
        _validate_scoped_command("nmap -Pn 10.8.128.122", "10.8.128.122", registry)

    def test_foreign_target_remains_blocked(self) -> None:
        registry = ScopeRegistry()
        registry.add_base_target("10.8.128.122")
        with self.assertRaises(PermissionError):
            _validate_scoped_command("nmap -Pn 10.8.128.123", "10.8.128.122", registry)


# ── 来源: test_scope_authorization_sources.py — 范围授权来源分级回归测试（5e19dc2a 复盘）。 ──
#    
#    核心语义：用户在界面"网络授权目标"显式输入的地址 = 直接授权输入，
#    启动即注册进 ScopeRegistry，不弹范围审批；只有任务书文本里提取到、
#    用户没有亲手填过的目标才需要独立审批。
#    
#    覆盖：
#    - _split_authorization_sources：用户输入目标从待审批集合中排除；
#    - ScopeRegistry.is_target_allowed：裸 IP / host:port / URL / 域名统一判定；
#    - 预授权注册后网络目标不再触发 scope 拦截的判定链路。

class SplitAuthorizationSourcesTest(unittest.TestCase):
    def test_user_entered_target_is_pre_authorized(self) -> None:
        # 5e19dc2a 场景：用户上传任务书并输入 10.8.128.122
        host, pending = _split_authorization_sources(
            ["10.8.128.122"], "10.8.128.122",
        )
        self.assertEqual(host, "10.8.128.122")
        self.assertEqual(pending, [])  # 无需审批 → 不弹窗

    def test_user_entered_target_with_port_matches_bare_host(self) -> None:
        # 用户输入带端口、任务书提取为带端口形式，主机部分一致即视为同一目标
        host, pending = _split_authorization_sources(
            ["10.8.128.122:22272"], "10.8.128.122:22272",
        )
        self.assertEqual(host, "10.8.128.122")
        self.assertEqual(pending, [])

    def test_taskbook_extra_targets_still_require_approval(self) -> None:
        host, pending = _split_authorization_sources(
            ["10.8.128.122", "10.8.128.200"], "10.8.128.122",
        )
        self.assertEqual(host, "10.8.128.122")
        self.assertEqual(pending, ["10.8.128.200"])

    def test_no_user_input_means_all_declared_pending(self) -> None:
        host, pending = _split_authorization_sources(
            ["10.8.128.122", "10.8.128.200"], None,
        )
        self.assertEqual(host, "")
        self.assertEqual(pending, ["10.8.128.122", "10.8.128.200"])

    def test_hostname_input_matched_against_taskbook_host(self) -> None:
        host, pending = _split_authorization_sources(
            ["node6.anna.nssctf.cn:22272"], "node6.anna.nssctf.cn",
        )
        self.assertEqual(host, "node6.anna.nssctf.cn")
        self.assertEqual(pending, [])

class ScopeRegistryTargetAllowedTest(unittest.TestCase):
    def test_ip_forms(self) -> None:
        registry = ScopeRegistry()
        registry.add_base_target("10.8.128.122")
        self.assertTrue(registry.is_target_allowed("10.8.128.122"))
        self.assertTrue(registry.is_target_allowed("10.8.128.122:22272"))
        self.assertTrue(registry.is_target_allowed("http://10.8.128.122:22272/"))
        self.assertFalse(registry.is_target_allowed("10.8.128.123"))
        self.assertFalse(registry.is_target_allowed(""))

    def test_hostname_forms(self) -> None:
        registry = ScopeRegistry()
        registry.add_base_target("node6.anna.nssctf.cn")
        self.assertTrue(registry.is_target_allowed("node6.anna.nssctf.cn"))
        self.assertTrue(registry.is_target_allowed("node6.anna.nssctf.cn:22272"))
        self.assertFalse(registry.is_target_allowed("node6.anna.nssf.cn"))

    def test_unregistered_host_not_allowed(self) -> None:
        registry = ScopeRegistry()
        self.assertFalse(registry.is_target_allowed("10.8.128.122"))

    def test_loopback_always_allowed(self) -> None:
        registry = ScopeRegistry()
        self.assertTrue(registry.is_target_allowed("127.0.0.1:8080"))

    def test_pre_authorization_unblocks_scope_gate_chain(self) -> None:
        # 复刻 dispatch_attack 的判定链：用户输入目标注册后，
        # declared 目标全部 is_target_allowed → scope_missing=False → 不拦截
        registry = ScopeRegistry()
        user_host, pending = _split_authorization_sources(
            ["10.8.128.122"], "10.8.128.122",
        )
        if user_host:
            registry.add_base_target(user_host)
        declared = ["10.8.128.122"]
        scope_missing = bool(declared) and not any(
            registry.is_target_allowed(item) for item in declared
        )
        self.assertFalse(scope_missing)
        self.assertEqual(pending, [])  # ensure_scope_approved 对其直接放行


# ── 来源: test_artex_transplants.py — ARTEX 三项移植（T1-T3）回归测试。 ──
#    
#    T1 LLM 熔断链：异常分类判据、熔断梯子、FailoverChatModel 切池序列、
#       parameters 属性级突变透传、CancelledError 直通、单 profile 不包装。
#    T2 资产图驱动调度：主循环咽喉点存在增量注入（源码契约）。
#    T3 冷事实摘要：SCHEMA bump、热层切片尊重 digest_upto、historical 投影、
#       维护闭包源码契约。

_test_artex_transplants__ROOT = Path(__file__).resolve().parent.parent

def _test_artex_transplants__chunk_text(chunk) -> str:
    content = getattr(chunk, "content", chunk)
    if isinstance(content, str):
        return content
    return "".join(getattr(b, "text", str(b)) for b in content)

# ── T1：异常分类 ──────────────────────────────────────────────────

class _Status(Exception):
    def __init__(self, status_code: int, message: str = "boom"):
        self.status_code = status_code
        super().__init__(message)

class _Named(Exception):
    """按类型名匹配的替身异常（不带 status_code）。"""

class TripableClassificationTest(unittest.TestCase):
    def test_status_code_duck_typing(self) -> None:
        self.assertTrue(_is_tripable(_Status(429, "rate limited")))
        self.assertTrue(_is_tripable(_Status(500, "boom")))
        self.assertTrue(_is_tripable(_Status(401, "auth")))
        self.assertTrue(_is_tripable(_Status(502, "bad gateway")))
        self.assertFalse(_is_tripable(_Status(400, "bad request")))
        self.assertFalse(_is_tripable(_Status(404, "not found")))
        self.assertFalse(_is_tripable(_Status(422, "unprocessable")))

    def test_type_name_matching(self) -> None:
        class APIConnectionError(Exception):
            pass

        class RateLimitError(Exception):
            pass

        self.assertTrue(_is_tripable(APIConnectionError("Connection error.")))
        self.assertTrue(_is_tripable(RateLimitError("limited")))

    def test_string_fallbacks(self) -> None:
        self.assertTrue(_is_tripable(RuntimeError("Upstream stream interrupted")))
        self.assertTrue(_is_tripable(RuntimeError("已达到 5 小时的使用上限")))
        self.assertTrue(_is_tripable(RuntimeError("Error code: 429")))

    def test_non_tripable(self) -> None:
        self.assertFalse(_is_tripable(RuntimeError("invalid request body shape")))
        self.assertFalse(_is_tripable(ValueError("bad value")))

    def test_cancelled_never_tripable(self) -> None:
        self.assertFalse(_is_tripable(asyncio.CancelledError()))

# ── T1：熔断梯子 ──────────────────────────────────────────────────

class BreakerLadderTest(unittest.TestCase):
    def setUp(self) -> None:
        _record_success("unit-key-a")  # 初始化

    def test_ladder_progression_and_reset(self) -> None:
        key = "unit-key-b"
        _record_failure(key, RuntimeError("429"))
        self.assertTrue(breaker_open(key))
        _record_failure(key, RuntimeError("429"))
        _record_failure(key, RuntimeError("429"))
        _record_failure(key, RuntimeError("429"))
        _record_success(key)
        self.assertFalse(breaker_open(key))
        # 再失败 → 梯子从头（60s）
        _record_failure(key, RuntimeError("429"))
        # 60s 内未过期
        self.assertTrue(breaker_open(key))

# ── T1：FailoverChatModel 切池行为 ────────────────────────────────

class _Backend:
    def __init__(self, name: str, behavior):
        self.name = name
        self._behavior = behavior
        self.calls = 0
        self.parameters = SimpleNamespace(thinking_enable=False)

    async def __call__(self, messages, tools=None, tool_choice=None, **kwargs):
        self.calls += 1
        behavior = self._behavior
        if isinstance(behavior, BaseException):
            raise behavior
        if callable(behavior):
            return await behavior(self)
        return SimpleNamespace(get_text_content=lambda: "ok")

class FailoverModelTest(unittest.TestCase):
    def setUp(self) -> None:
        from LLM.failover import reset_breakers
        reset_breakers()

    def _make(self, behaviors: dict[str, Exception | None]):
        backends = {
            key: _Backend(key, behaviors.get(key))
            for key in ("primary", "alt1", "alt2")
        }
        chain = list(behaviors.keys())
        wrapper = FailoverChatModel.__new__(FailoverChatModel)
        wrapper._runtime = SimpleNamespace()
        wrapper._intensity = "medium"
        wrapper._temperature = 0.2
        wrapper._model_name = None
        wrapper._web_search = None
        wrapper._vision = False
        wrapper._keys = chain
        wrapper._backends = [backends["primary"]]
        wrapper._last_ok = 0
        wrapper._pending_ctx = None
        # 预置全部 backend（跳过懒构建路径，聚焦切池序列）
        wrapper._backends = [backends[k] for k in chain]
        return wrapper, backends

    def test_failover_on_tripable_then_success(self) -> None:
        wrapper, backends = self._make({
            "primary": RuntimeError("Upstream stream interrupted"),
            "alt1": None,
            "alt2": None,
        })
        result = asyncio.run(wrapper([SimpleNamespace()]))
        self.assertEqual(backends["primary"].calls, 1)
        self.assertEqual(backends["alt1"].calls, 1)
        self.assertEqual(backends["alt2"].calls, 0)
        self.assertTrue(breaker_open("primary"))

    def test_all_exhausted_reraises_last(self) -> None:
        wrapper, backends = self._make({
            "primary": RuntimeError("429"),
            "alt1": RuntimeError("使用上限"),
            "alt2": RuntimeError("connection reset"),
        })
        with self.assertRaises(RuntimeError):
            asyncio.run(wrapper([SimpleNamespace()]))
        for backend in backends.values():
            self.assertEqual(backend.calls, 1)

    def test_non_tripable_raises_immediately(self) -> None:
        wrapper, backends = self._make({
            "primary": RuntimeError("invalid request body"),
            "alt1": None,
            "alt2": None,
        })
        with self.assertRaises(RuntimeError):
            asyncio.run(wrapper([SimpleNamespace()]))
        self.assertEqual(backends["alt1"].calls, 0)

    def test_cancelled_passthrough(self) -> None:
        wrapper, backends = self._make({"primary": None, "alt1": None, "alt2": None})

        async def cancelled(backend_self):
            raise asyncio.CancelledError()

        backends["primary"]._behavior = cancelled
        with self.assertRaises(asyncio.CancelledError):
            asyncio.run(wrapper([SimpleNamespace()]))
        self.assertEqual(backends["alt1"].calls, 0)

    def test_open_breaker_skipped(self) -> None:
        wrapper, backends = self._make({
            "primary": RuntimeError("429"),
            "alt1": None,
            "alt2": None,
        })
        asyncio.run(wrapper([SimpleNamespace()]))
        # primary 熔断开启 → 再次调用直接从 alt1 开始（primary 不再被调用）
        asyncio.run(wrapper([SimpleNamespace()]))
        self.assertEqual(backends["primary"].calls, 1)
        self.assertEqual(backends["alt1"].calls, 2)

    def test_parameters_mutation_lands_on_active(self) -> None:
        wrapper, backends = self._make({
            "primary": RuntimeError("429"),
            "alt1": None,
            "alt2": None,
        })
        asyncio.run(wrapper([SimpleNamespace()]))  # active → alt1
        wrapper.parameters.thinking_enable = True
        self.assertTrue(backends["alt1"].parameters.thinking_enable)
        self.assertFalse(backends["primary"].parameters.thinking_enable)

    def test_usage_ctx_forwarded_to_all_backends(self) -> None:
        wrapper, backends = self._make({
            "primary": RuntimeError("429"),
            "alt1": None,
            "alt2": None,
        })
        wrapper._lingshu_usage_ctx = {
            "user_id": 13, "session_id": "s1", "role": "attack",
        }
        for backend in backends.values():
            self.assertEqual(backend._lingshu_usage_ctx["user_id"], 13)

class ChainKeysTest(unittest.TestCase):
    def test_chain_excludes_current_and_caps(self) -> None:
        runtime = SimpleNamespace(custom_llm_configs={
            "primary": {}, "alt1": {}, "alt2": {}, "alt3": {}, "alt4": {},
        })
        chain = build_chain_keys(runtime, "primary")
        self.assertEqual(chain[0], "primary")
        self.assertEqual(len(chain), 4)  # 主 + 3 alt

    def test_empty_pool_no_chain(self) -> None:
        runtime = SimpleNamespace(custom_llm_configs={})
        chain = build_chain_keys(runtime, "primary")
        self.assertEqual(chain, ["primary"])

# ── T1：create_model 挂载契约 ─────────────────────────────────────

class CreateModelWiringTest(unittest.TestCase):
    def test_wiring_present(self) -> None:
        src = (_test_artex_transplants__ROOT / "LLM" / "model.py").read_text(encoding="utf-8")
        self.assertIn("FailoverChatModel", src)
        self.assertIn("build_chain_keys(runtime, provider)", src)
        self.assertIn("failover_enabled()", src)

# ── T2：资产图驱动调度 ────────────────────────────────────────────

class AssetHintContractTest(unittest.TestCase):
    def test_mount_point_exists(self) -> None:
        src = (_test_artex_transplants__ROOT / "main.py").read_text(encoding="utf-8")
        # 读取点已迁至运行时容器（M1）：mission 局部变量不复存在
        self.assertIn("new_assets = mission_runtime.mission.assets[_asset_mark:]", src)
        self.assertIn("[资产图更新]", src)
        self.assertIn("_asset_mark = len(mission_runtime.mission.assets)", src)

# ── T3：冷事实摘要 ────────────────────────────────────────────────

class ColdDigestTest(unittest.TestCase):
    def test_schema_bumped(self) -> None:
        from core.TaskState import SCHEMA_VERSION
        self.assertEqual(SCHEMA_VERSION, 10)

    def test_hot_slice_respects_digest_upto(self) -> None:
        temp = tempfile.TemporaryDirectory()
        try:
            m = MissionState(target="1.2.3.4", goal="g", authorized=True)
            m.transition(Phase.RECON, "t")
            m.transition(Phase.ANALYSIS, "t")
            seed = m.add_evidence("recon", "recon_report", "种子")
            for i in range(30):
                m.add_fact(f"事实 {i}", "recon", [seed.id])
            m.facts_digest = "旧事实要点摘要"
            m.facts_digest_upto = 22
            layers = m.context_layers(limit=8)
            ids = [f["id"] for f in layers["core_state"]["facts"]]
            # 热层从 22 之后开始（facts[22:][-8:] = 事实 22..29）
            self.assertEqual(len(ids), 8)
            self.assertNotIn("f1", ids)
            hist = layers["historical_context"]["facts_digest"]
            self.assertEqual(hist["covers_facts_upto"], 22)
            self.assertEqual(hist["total_facts"], 30)
            self.assertIn("要点摘要", hist["text"])
        finally:
            temp.cleanup()

    def test_maintenance_closure_present(self) -> None:
        src = (_test_artex_transplants__ROOT / "main.py").read_text(encoding="utf-8")
        self.assertIn("async def _maintain_facts_digest", src)
        self.assertIn("facts_cold_digest", src)
        self.assertIn("_FACTS_COLD_THRESHOLD = 24", src)
        self.assertIn("_DIGEST_MIN_INTERVAL = 300.0", src)
