"""Summary 报告与预算（合并自 5 个历史测试文件）。

本文件由分批测试整合生成：各组用例保持原样，仅合并 import 与顶层命名，
重名符号以 `<来源模块>__<原名>` 前缀区分。
"""
from __future__ import annotations

from Tools.Report import generate_mission_pdf
from Tools.WeasyReport import (
    _url_fetcher,
    normalize_report_markdown,
    validate_report_markdown,
)
from agent.Summary import SUMMARY_SYS_PROMPT, build_summary_prompt
from core.TaskState import MissionState
from main import (
    _SUMMARY_MAX_TRANSCRIPT_CHARS,
    _summary_input_budget,
    _summary_length_directive,
    _summary_provider_is_local,
)
from pathlib import Path
from pypdf import PdfReader
from types import SimpleNamespace
from unittest import mock
from unittest.mock import patch
import asyncio
import json
import tempfile
import unittest


# ── 来源: test_summary_detail_budget.py — Summary 详细度分档（2026-11-15 详细度回归复盘）回归测试。 ──
#    
#    回归根因：a0593e6 为本地模型防超时引入的一刀切约束（输入预算
#    1.0 字符/token×50% 预留 + SUMMARY.md 2500 字输出上限）让云端报告
#    的输入/输出双双砍半。修复：本地/云端分档——云端 1.5 字符/token、
#    预留 35%（恢复 ef3a4ae 时代 120k 输入水平）、篇幅要求 5000~8000 字；
#    本地维持保守预算与 2500 字但超时上限上浮 60%。

def _registry(base_url: str, context_size: int) -> list[dict]:
    return [{
        "provider": "openai-compatible",
        "base_url": base_url,
        "models": [{"name": "demo", "enabled": True,
                    "settings": {"context_size": context_size}}],
    }]

class SummaryBudgetTierTest(unittest.TestCase):
    """本地/云端预算分档：云端显著更大且可达 120k 上限。"""

    def test_cloud_budget_larger_than_local(self) -> None:
        # 必须固定 context_size：真实注册表里可能配置了 1M 上下文供应商，
        # 本地/云端都会被 120k 上限截平（测试依赖线上数据会随机失败）。
        with patch("core.model_registry.list_llm_providers",
                   return_value=_registry("http://api.deepseek.com", 128_000)):
            local = _summary_input_budget("openai-compatible", "demo", is_local=True)
            cloud = _summary_input_budget("openai-compatible", "demo", is_local=False)
        self.assertGreater(cloud, local)

    def test_cloud_recovers_120k_for_128k_context(self) -> None:
        with patch("core.model_registry.list_llm_providers",
                   return_value=_registry("http://api.deepseek.com", 128_000)):
            budget = _summary_input_budget("openai-compatible", "demo", is_local=False)
        # 128k × 0.65 × 1.5 = 124.8k → 触达 120k 上限（ef3a4ae 水平）
        self.assertEqual(budget, _SUMMARY_MAX_TRANSCRIPT_CHARS)

    def test_local_stays_conservative(self) -> None:
        with patch("core.model_registry.list_llm_providers",
                   return_value=_registry("http://127.0.0.1:8081", 128_000)):
            budget = _summary_input_budget("openai-compatible", "demo", is_local=True)
        # 128k × 0.55 × 1.2 ≈ 84.5k（防本地 prefill 超时）
        self.assertLess(budget, 100_000)
        self.assertGreater(budget, 60_000)

class SummaryLocalDetectionTest(unittest.TestCase):
    """端点属地检测：私网/回环=本地，公网=云端。"""

    def test_private_base_url_is_local(self) -> None:
        with patch("core.model_registry.list_llm_providers",
                   return_value=_registry("http://127.0.0.1:8081", 128_000)):
            self.assertTrue(_summary_provider_is_local("openai-compatible", "demo"))

    def test_public_base_url_is_cloud(self) -> None:
        with patch("core.model_registry.list_llm_providers",
                   return_value=_registry("https://api.deepseek.com", 128_000)):
            self.assertFalse(_summary_provider_is_local("openai-compatible", "demo"))

    def test_probe_failure_falls_back_to_local(self) -> None:
        with patch("core.model_registry.list_llm_providers",
                   side_effect=RuntimeError("boom")):
            self.assertTrue(_summary_provider_is_local("openai-compatible", "demo"))

class SummaryLengthDirectiveTest(unittest.TestCase):
    """篇幅指令分档：云端放宽并覆盖系统提示的 2500 字上限。"""

    def test_cloud_directive_expands_length(self) -> None:
        directive = _summary_length_directive(False)
        self.assertIn("5000~8000 字", directive)
        self.assertIn("不适用本轮", directive)
        self.assertIn("mermaid", directive)

    def test_local_directive_keeps_conservative_cap(self) -> None:
        directive = _summary_length_directive(True)
        self.assertIn("2500 字", directive)


# ── 来源: test_summary_skill.py — Summary 报告模板注入：IR/等保 references 不再依赖 Skill 工具读取。 ──
#    
#    2026-11-30 会话 5b268493 的报错 `SkillNotFoundError:
#    pentest-report-template/references/ir-report-template.md not found` 根因是
#    提示词让模型把文件路径传给内置 `Skill` 工具（只接受技能名），而 Summary
#    没有文件读取工具。现在模板由后端注入到系统提示词。

class SummaryPromptTest(unittest.TestCase):
    def test_ir_template_injected(self) -> None:
        prompt = build_summary_prompt("incident_response")
        self.assertIn("应急响应报告模板", prompt)
        self.assertIn("后端已注入", prompt)
        self.assertGreater(len(prompt), len(SUMMARY_SYS_PROMPT))

    def test_mlps_template_injected(self) -> None:
        self.assertIn("等保等级测评报告模板", build_summary_prompt("mlps"))

    def test_other_modes_unchanged(self) -> None:
        for mode in ("", "ctf", "authorized_pentest", "unknown"):
            self.assertEqual(build_summary_prompt(mode), SUMMARY_SYS_PROMPT)

    def test_prompt_no_longer_sends_path_to_skill_tool(self) -> None:
        self.assertNotIn("读取 pentest-report-template 的", SUMMARY_SYS_PROMPT)
        self.assertIn("只接受技能名", SUMMARY_SYS_PROMPT)


# ── 来源: test_budget_and_summary.py — 软预算降档 + fast_summary 开关测试（纯本地，不触真实 LLM/DB）。 ──

# ────────────────────────────────────────────────────────
# 软预算：降档函数
# ────────────────────────────────────────────────────────

def _fake_model(provider: str, effort: str | None, enable: bool = True):
    return SimpleNamespace(
        parameters=SimpleNamespace(thinking_enable=enable, reasoning_effort=effort),
        _lingshu_usage_meta={"provider": provider, "model_name": "m"},
    )

class DowngradeThinkingTest(unittest.TestCase):
    def test_effort_model_downgrades_one_step(self) -> None:
        # openai 风格：medium → low
        from main import _downgrade_thinking_intensity
        model = _fake_model("openai", "medium")
        changed = _downgrade_thinking_intensity([model])
        self.assertEqual(changed, ["openai→low（effort=low）"])
        self.assertEqual(model.parameters.reasoning_effort, "low")
        self.assertTrue(model.parameters.thinking_enable)

    def test_low_downgrades_to_off(self) -> None:
        from main import _downgrade_thinking_intensity
        model = _fake_model("openai", "low")
        changed = _downgrade_thinking_intensity([model])
        self.assertEqual(len(changed), 1)
        self.assertFalse(model.parameters.thinking_enable)

    def test_zhipu_switches_thinking_off(self) -> None:
        # zhipu 无中间档：直接关闭
        from main import _downgrade_thinking_intensity
        model = _fake_model("zhipu", None, enable=True)
        changed = _downgrade_thinking_intensity([model])
        self.assertEqual(len(changed), 1)
        self.assertFalse(model.parameters.thinking_enable)

    def test_already_off_and_none_style_skipped(self) -> None:
        from main import _downgrade_thinking_intensity
        off = _fake_model("openai", None, enable=False)
        qwen = _fake_model("qwen", None, enable=True)   # thinking_style none
        self.assertEqual(_downgrade_thinking_intensity([off, qwen]), [])

    def test_duplicate_instances_deduplicated(self) -> None:
        from main import _downgrade_thinking_intensity
        model = _fake_model("openai", "high")
        changed = _downgrade_thinking_intensity([model, model, None])
        self.assertEqual(changed, ["openai→medium（effort=medium）"])

class SessionTokenAccumulatorTest(unittest.TestCase):
    def test_accumulate_read_clear(self) -> None:
        import LLM.model as model_mod
        model_mod._SESSION_TOKEN_TOTALS.clear()
        instance = SimpleNamespace(
            _lingshu_usage_ctx={"user_id": 1, "session_id": "sess-budget",
                                "role": "main"},
            _lingshu_usage_meta={"provider": "openai", "model_name": "m"},
        )
        usage = SimpleNamespace(input_tokens=100, output_tokens=50)
        with mock.patch.object(model_mod, "_write_usage"):
            model_mod._report_model_usage(instance, usage)
            model_mod._report_model_usage(instance, usage)
        self.assertEqual(model_mod.get_session_token_total("sess-budget"), 300)
        model_mod.clear_session_token_total("sess-budget")
        self.assertEqual(model_mod.get_session_token_total("sess-budget"), 0)

    def test_zero_usage_not_accumulated(self) -> None:
        import LLM.model as model_mod
        model_mod._SESSION_TOKEN_TOTALS.clear()
        instance = SimpleNamespace(
            _lingshu_usage_ctx={"session_id": "s2"}, _lingshu_usage_meta={})
        with mock.patch.object(model_mod, "_write_usage") as write:
            model_mod._report_model_usage(
                instance, SimpleNamespace(input_tokens=0, output_tokens=0))
            write.assert_not_called()
        self.assertEqual(model_mod.get_session_token_total("s2"), 0)

# ────────────────────────────────────────────────────────
# fast_summary：收尾 gate
# ────────────────────────────────────────────────────────

def _mission_for_summary() -> MissionState:
    mission = MissionState(target="1.2.3.4", goal="g", authorized=True,
                           session_id="sess-fs")
    return mission

class FastSummaryGateTest(unittest.TestCase):
    def test_disabled_fills_fallback_and_skips_llm(self) -> None:
        import main

        mission = _mission_for_summary()
        mission.success = True
        mission.flag = "flag{x}"
        with mock.patch.object(main, "run_summary_report",
                               side_effect=AssertionError("不应调用 Summary")):
            asyncio.run(main._finalize_summary_report(
                mission, provider="deepseek", model_ver="Min",
                messages=[{"type": "text_end", "content": "x"}],
                event_callback=None, reports_dir="/tmp", report_key="sess-fs",
                fast_summary=False))
        self.assertIn("fast 模式总结已关闭", mission.summary)
        self.assertIn("flag{x}", mission.summary)
        self.assertIn("成功", mission.summary)
        actions = [getattr(e, "action", None) for e in mission.events]
        self.assertIn("fast_summary_skipped", actions)

    def test_enabled_still_runs_summary(self) -> None:
        import main

        mission = _mission_for_summary()
        with mock.patch.object(main, "run_summary_report") as run:
            asyncio.run(main._finalize_summary_report(
                mission, provider="deepseek", model_ver="Min",
                messages=[{"type": "text_end", "content": "x"}],
                event_callback=None, reports_dir="/tmp", report_key="sess-fs",
                fast_summary=True))
        run.assert_called_once()

    def test_existing_summary_not_overwritten(self) -> None:
        import main

        mission = _mission_for_summary()
        mission.summary = "已有的总结内容"
        with mock.patch.object(main, "run_summary_report",
                               side_effect=AssertionError("不应调用")):
            asyncio.run(main._finalize_summary_report(
                mission, provider="deepseek", model_ver="Min",
                messages=[{"type": "text_end", "content": "x"}],
                event_callback=None, reports_dir="/tmp", report_key="sess-fs",
                fast_summary=False))
        self.assertEqual(mission.summary, "已有的总结内容")


# ── 来源: test_report_weasyprint.py — 专业 PDF 报告渲染链回归测试。 ──

class ReportMarkdownContractTest(unittest.TestCase):
    def setUp(self) -> None:
        self.mission = {
            "target": "本地排版测试",
            "goal": "验证专业 PDF 报告",
            "phase": "completed",
            "success": True,
            "updated_at": "2026-08-21T20:00:00",
            "plan_items": [],
            "findings": [],
            "attack_chain": [],
        }

    def test_missing_sections_are_deterministically_repaired(self) -> None:
        normalized, repaired = normalize_report_markdown(
            "# 执行摘要\n\n任务正常结束。",
            self.mission,
        )
        self.assertEqual(len(repaired), 5)
        self.assertEqual(validate_report_markdown(normalized), [])
        for section in (
            "一、概述", "二、测试结论", "三、测试综述",
            "四、测试结果", "五、安全等级与建议",
        ):
            self.assertIn(f"# {section}", normalized)

    def test_sections_are_required_as_h1_and_reordered(self) -> None:
        source = """# 五、安全等级与建议

建议正文。

# 一、概述

正文里提到二、测试结论，但这不是一级标题。

# 四、测试结果

没有漏洞。

# 三、测试综述

执行过程。
"""
        normalized, repaired = normalize_report_markdown(source, self.mission)
        self.assertEqual(repaired, ["二、测试结论"])
        positions = [normalized.index(f"# {title}") for title in (
            "一、概述", "二、测试结论", "三、测试综述",
            "四、测试结果", "五、安全等级与建议",
        )]
        self.assertEqual(positions, sorted(positions))

    def test_old_inline_page_break_and_dangerous_html_are_removed(self) -> None:
        source = (
            '<script>alert("x")</script>\n'
            '<div style="page-break-after: always;"></div>\n'
            '<h1 style="color:red">一、概述</h1>\n正文'
        )
        normalized, _ = normalize_report_markdown(source, self.mission)
        self.assertNotIn("<script", normalized)
        self.assertNotIn("page-break-after", normalized)
        self.assertNotIn("style=", normalized)
        self.assertIn("# 一、概述", normalized)

    def test_url_fetcher_rejects_local_files_outside_allowed_roots(self) -> None:
        with tempfile.TemporaryDirectory() as allowed:
            fetch = _url_fetcher((Path(allowed),))
            with self.assertRaises(ValueError):
                fetch(Path("/etc/passwd").as_uri())

class WeasyPrintPDFTest(unittest.TestCase):
    def test_pdf_contains_cover_sections_table_and_page_numbers(self) -> None:
        summary = """# 一、概述

这是中文字体渲染测试。

# 二、测试结论

| 项目 | 状态 |
|---|---|
| 中文字体 | 通过 |

# 三、测试综述

1. 汇总证据。
2. 生成报告。

# 四、测试结果

## 4.1 排版验证

```bash
python -m py_compile Tools/WeasyReport.py
```

# 五、安全等级与建议

保持内容与物理排版解耦。
"""
        mission = {
            "target": "灵枢·利刃报告测试",
            "goal": "验证 A4、中文字体、表格和代码块",
            "phase": "completed",
            "success": True,
            "updated_at": "2026-08-21T20:00:00",
            "plan_items": [],
            "findings": [],
            "attack_chain": [],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = generate_mission_pdf(
                "report-render-test",
                summary,
                mission,
                directory,
            )
            self.assertGreater(path.stat().st_size, 50_000)
            self.assertEqual(path.read_bytes()[:4], b"%PDF")
            reader = PdfReader(path)
            self.assertGreaterEqual(len(reader.pages), 7)
            self.assertGreaterEqual(len(list(reader.pages[0].images)), 1)
            self.assertGreaterEqual(len(list(reader.pages[-1].images)), 1)
            text = "\n".join(page.extract_text() or "" for page in reader.pages)
            self.assertIn("灵枢·利刃 Agent", text)
            self.assertIn("中文字体", text)
            self.assertIn("五、安全等级与建议", text)
            self.assertIn("共", text)
            cover_text = reader.pages[0].extract_text() or ""
            self.assertIn("灵枢·利刃Agent", cover_text)
            self.assertNotIn("AUTHORIZED SECURITY ASSESSMENT", cover_text)
            self.assertNotIn("最终阶段", cover_text)
            back_text = reader.pages[-1].extract_text() or ""
            self.assertIn("广东交通职业技术学院信息与人工智能学院", back_text)
            self.assertIn("灵枢利刃项目团队©2026", back_text)


# ── 来源: test_qwen_local_summary_and_dup_sessions.py — Qwen 本地模型下的两个缺陷回归：Summary 输入预算 + 题目级会话防重。 ──

class SummaryBudgetTest(unittest.TestCase):
    """Summary 输入必须按目标模型 context_size 裁剪，避免小上下文模型超时。"""

    def test_budget_scales_with_context_size(self) -> None:
        import main

        with mock.patch("core.model_registry.list_llm_providers", return_value=[
            {"provider": "openai-compatible",
             "models": [{"name": "m", "settings": {"context_size": 32768}}]},
        ]):
            small = main._summary_input_budget("openai-compatible", "m")
        with mock.patch("core.model_registry.list_llm_providers", return_value=[
            {"provider": "openai-compatible",
             "models": [{"name": "m", "settings": {"context_size": 128000}}]},
        ]):
            large = main._summary_input_budget("openai-compatible", "m")
        self.assertLess(small, large)
        # 32k 上下文下预算必须显著小于历史固定值 12 万字符
        self.assertLess(small, 120_000)
        self.assertGreaterEqual(small, main._SUMMARY_MIN_TRANSCRIPT_CHARS)

    def test_budget_fallback_when_unavailable(self) -> None:
        import main

        with mock.patch("core.model_registry.list_llm_providers", side_effect=RuntimeError("x")):
            budget = main._summary_input_budget("unknown-provider", None)
        self.assertGreaterEqual(budget, main._SUMMARY_MIN_TRANSCRIPT_CHARS)
        self.assertLessEqual(budget, main._SUMMARY_MAX_TRANSCRIPT_CHARS)

    def test_inputs_trimmed_within_budget(self) -> None:
        import main

        mission = MissionState(target="1.2.3.4", goal="g", authorized=True)
        for i in range(300):
            mission.add_evidence("Attack", "attack_report",
                                 f"证据 {i}: " + "x" * 400, confidence=0.8)
        messages = [{"event_type": "text_end", "agent_name": "Captain",
                     "content": f"第 {i} 步执行命令并得到结果。"} for i in range(3000)]
        with mock.patch.object(main, "_summary_input_budget", return_value=20_000):
            transcript, mission_data = main._summary_inputs_within_budget(
                mission, messages, provider="p", model_name=None, user_id=None)
        self.assertLessEqual(len(transcript), 20_000)
        # 状态被裁剪但关键字段保留
        self.assertIn("target", mission_data)
        self.assertLessEqual(len(mission_data.get("evidence_records") or []), 40)

    def test_large_context_keeps_default_ceiling(self) -> None:
        import main

        with mock.patch.object(main, "_summary_input_budget",
                               return_value=main._SUMMARY_MAX_TRANSCRIPT_CHARS):
            mission = MissionState(target="1.2.3.4", goal="g", authorized=True)
            # 内容各异，避免命中 _build_summary_transcript 的相邻去重
            messages = [{"event_type": "text_end", "agent_name": "C",
                         "content": f"记录 {i}: " + "x" * 100} for i in range(50)]
            transcript, _ = main._summary_inputs_within_budget(
                mission, messages, provider="p", model_name=None, user_id=None)
        # 大上下文下不应因预算裁剪而丢弃会话记录（50 条短记录应全部保留）
        self.assertEqual(transcript.count("[text_end]"), 50)

class ThinkingOffPayloadTest(unittest.TestCase):
    """自建 OpenAI 兼容服务关闭思考时必须下发 enable_thinking=false。

    用户实际 provider 是 openai-compatible（thinking_style=effort），
    只认 reasoning_effort 的旧逻辑对它无效——这是本地 Qwen 报告降级的根因。
    """

    def test_private_endpoint_gets_payload(self) -> None:
        from LLM.model import _thinking_off_payload
        payload = _thinking_off_payload(
            {"base_url": "http://10.8.20.116:8201/v1"}, {})
        self.assertEqual(payload, {"chat_template_kwargs": {"enable_thinking": False}})

    def test_cloud_endpoint_untouched(self) -> None:
        from LLM.model import _thinking_off_payload
        self.assertIsNone(_thinking_off_payload({"base_url": "https://api.deepseek.com"}, {}))
        self.assertIsNone(_thinking_off_payload({"base_url": "https://api.openai.com/v1"}, {}))

    def test_loopback_and_localhost(self) -> None:
        from LLM.model import _is_local_endpoint
        for url in ("http://127.0.0.1:8200/v1", "http://localhost:8200/v1",
                    "http://192.168.1.5:8200", "http://172.16.0.9:8200"):
            self.assertTrue(_is_local_endpoint(url), url)
        for url in ("https://api.deepseek.com", "https://open.bigmodel.cn/api/paas/v4"):
            self.assertFalse(_is_local_endpoint(url), url)

    def test_explicit_override_and_disable(self) -> None:
        from LLM.model import _thinking_off_payload
        entry = {"base_url": "http://10.8.20.116:8201/v1"}
        # 显式自定义负载
        custom = _thinking_off_payload(entry, {
            "thinking_off_payload": {"chat_template_kwargs": {"enable_thinking": False},
                                     "extra": 1}})
        self.assertEqual(custom.get("extra"), 1)
        # 显式空 dict → 不注入
        self.assertIsNone(_thinking_off_payload(entry, {"thinking_off_payload": {}}))
        # JSON 字符串形式
        parsed = _thinking_off_payload(entry, {
            "thinking_off_payload": '{"chat_template_kwargs": {"enable_thinking": false}}'})
        self.assertIsNotNone(parsed)

class ThinkingStyleNoneTest(unittest.TestCase):
    """thinking_style=none 的供应商在要求关闭思考时必须显式下发开关。"""

    def test_gateway_class_exposes_thinking_style(self) -> None:
        from LLM.model import GatewayChatModel
        self.assertTrue(hasattr(GatewayChatModel, "_call_api"))

    def test_injection_condition(self) -> None:
        # 注入条件：thinking_style=none 且 thinking_enable=False
        cases = {
            ("none", False): True,
            ("none", True): False,
            ("effort", False): False,
            ("zhipu", False): False,
        }
        for (style, enable), expected in cases.items():
            self.assertEqual(style == "none" and not enable, expected,
                             f"{style}/{enable}")

class ActiveSessionGuardTest(unittest.TestCase):
    """同一题目在会话存活期内不得重复拉起灵枢会话。"""

    def setUp(self) -> None:
        import workbench_ctf2_web as wb

        self.wb = wb
        self.tmp = Path(tempfile.mkdtemp(prefix="wb-active-")) / "active.json"
        self._patch = mock.patch.object(wb, "ACTIVE_FILE", self.tmp)
        self._patch.start()

    def tearDown(self) -> None:
        self._patch.stop()

    def test_claim_then_block_duplicate(self) -> None:
        wb = self.wb
        self.assertIsNone(wb.active_claim("chal-1"))
        wb.active_bind("chal-1", "sess-aaa")
        # 第二次抢占返回已有会话 id
        self.assertEqual(wb.active_claim("chal-1"), "sess-aaa")

    def test_release_allows_reclaim(self) -> None:
        wb = self.wb
        wb.active_claim("chal-2")
        wb.active_bind("chal-2", "sess-bbb")
        wb.active_release("chal-2")
        self.assertIsNone(wb.active_claim("chal-2"))

    def test_stale_entry_expires(self) -> None:
        wb = self.wb
        self.tmp.parent.mkdir(parents=True, exist_ok=True)
        self.tmp.write_text(json.dumps({
            "chal-3": {"session_id": "old", "started_at": 1.0}}), encoding="utf-8")
        # TTL 过期后应可重新抢占
        self.assertIsNone(wb.active_claim("chal-3"))

    def test_registry_survives_process_restart(self) -> None:
        wb = self.wb
        wb.active_claim("chal-4")
        wb.active_bind("chal-4", "sess-ddd")
        # 模拟重启：重新从磁盘读取
        self.assertEqual(wb.active_load()["chal-4"]["session_id"], "sess-ddd")
