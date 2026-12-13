"""长期记忆（合并自 3 个历史测试文件）。

本文件由分批测试整合生成：各组用例保持原样，仅合并 import 与顶层命名，
重名符号以 `<来源模块>__<原名>` 前缀区分。
"""
from __future__ import annotations

from Tools import AgenticMemory
from pathlib import Path
from unittest import mock
from unittest.mock import patch
import Tools.AgenticMemory as am
import json
import sys
import tempfile
import types
import unittest


# ── 来源: test_agentic_memory_archive.py — 冷热长期记忆归档的回归测试。 ──

try:
    from Tools import AgenticMemory
except ModuleNotFoundError as exc:
    # 记忆归档是纯文件逻辑；允许在未安装 AgentScope 的轻量 CI 中独立回归。
    if exc.name not in {"jsonschema", "agentscope"}:
        raise
    tooling_stub = types.ModuleType("Tools.tooling")
    tooling_stub.AllowedFunctionTool = object
    sys.modules["Tools.tooling"] = tooling_stub
    from Tools import AgenticMemory

class AgenticMemoryArchiveTests(unittest.TestCase):
    def test_overflow_becomes_sanitized_rag_card(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            memory_file = root / "agentic_memory.json"
            archive_dir = root / ".RAG" / "long-memory"
            missions = [
                {
                    "timestamp": f"2026-01-01T00:00:{index:02d}",
                    "target": f"10.0.0.{index}",
                    "goal": f"检查 http://target{index}.example.test 的 CVE-2024-12345",
                    "plan": "验证 CVE-2024-12345",
                    "attack_chain": [{"service": "Apache", "cve": "CVE-2024-12345"}],
                    "success": True,
                    "summary": "flag{must-not-be-indexed}",
                    "flag": "flag{must-not-be-indexed}",
                }
                for index in range(50)
            ]
            memory_file.write_text(json.dumps({"missions": missions, "techniques": {}}), encoding="utf-8")
            with patch.object(AgenticMemory, "_MEMORY_FILE", str(memory_file)), patch.object(
                AgenticMemory, "_RAG_ARCHIVE_DIR", archive_dir,
            ):
                AgenticMemory.save_mission(
                    target="192.168.1.1",
                    goal="new task",
                    plan="new plan",
                    attack_chain=[],
                    success=False,
                    summary="new summary",
                    flag="flag{new-secret}",
                )

            stored = json.loads(memory_file.read_text(encoding="utf-8"))
            self.assertEqual(len(stored["missions"]), 50)
            cards = list(archive_dir.glob("*.md"))
            self.assertEqual(len(cards), 1)
            card = cards[0].read_text(encoding="utf-8")
            self.assertIn("CVE-2024-12345", card)
            self.assertNotIn("10.0.0.0", card)
            self.assertNotIn("flag{must-not-be-indexed}", card)
            self.assertNotIn("http://target0.example.test", card)

class ExtractLessonsTests(unittest.TestCase):
    """P0-D：任务后反思沉淀 — extract_lessons 与 lessons 归档。"""

    def test_extract_lessons_from_failed_paths(self) -> None:
        failed = [
            {"failure_type": "transient", "failure_reason": "连接 10.0.0.5:8080 超时"},
            {"failure_type": "transient", "failure_reason": "连接 10.0.0.5:8080 超时"},  # 去重
            {"failure_type": "parameter", "failure_reason": "payload 格式错误"},
        ]
        lessons = AgenticMemory.extract_lessons(failed_paths=failed, success=False)
        self.assertEqual(len(lessons), 2)  # 去重后 2 条
        self.assertIn("临时性失败", lessons[0])
        self.assertIn("参数错误", lessons[1])
        # 脱敏：不泄露目标 IP
        self.assertNotIn("10.0.0.5", " ".join(lessons))

    def test_extract_lessons_accepts_records(self) -> None:
        class FakeRecord:
            failure_type = "method"
            failure_reason = "超迭代无有效结果"

        lessons = AgenticMemory.extract_lessons(failed_paths=[FakeRecord()])
        self.assertEqual(lessons, ["方法失效: 超迭代无有效结果"])

    def test_extract_lessons_success_path(self) -> None:
        lessons = AgenticMemory.extract_lessons(
            failed_paths=[],
            attack_chain=[{"service": "Apache", "cve": "CVE-2021-41773"}],
            success=True,
        )
        self.assertTrue(any("成功路径: Apache" in line for line in lessons))
        self.assertTrue(any("CVE-2021-41773" in line for line in lessons))

    def test_save_mission_persists_lessons(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            memory_file = root / "agentic_memory.json"
            with patch.object(AgenticMemory, "_MEMORY_FILE", str(memory_file)):
                AgenticMemory.save_mission(
                    target="192.168.1.1",
                    goal="test goal",
                    plan="plan",
                    attack_chain=[],
                    success=False,
                    summary="summary",
                    flag=None,
                    lessons=["临时性失败: 连接超时", "方法失效: 超迭代"],
                )
            stored = json.loads(memory_file.read_text(encoding="utf-8"))
            self.assertEqual(stored["missions"][-1]["lessons"], [
                "临时性失败: 连接超时", "方法失效: 超迭代",
            ])

    def test_archive_card_contains_sanitized_lessons(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            memory_file = root / "agentic_memory.json"
            archive_dir = root / ".RAG" / "long-memory"
            missions = [
                {
                    "timestamp": f"2026-02-01T00:00:{index:02d}",
                    "target": f"10.0.0.{index}",
                    "goal": "验证",
                    "plan": "p",
                    "attack_chain": [],
                    "success": False,
                    "summary": "s",
                    "lessons": [f"失败路径: 连接 10.0.0.{index} 超时"],
                }
                for index in range(50)
            ]
            memory_file.write_text(
                json.dumps({"missions": missions, "techniques": {}}),
            )
            with patch.object(AgenticMemory, "_MEMORY_FILE", str(memory_file)), patch.object(
                AgenticMemory, "_RAG_ARCHIVE_DIR", archive_dir,
            ):
                AgenticMemory.save_mission(
                    target="192.168.1.1", goal="new", plan="p",
                    attack_chain=[], success=True, summary="s",
                    lessons=["成功路径: Nginx 可利用 CVE-2024-99999"],
                )
            cards = list(archive_dir.glob("*.md"))
            self.assertEqual(len(cards), 1)
            card = cards[0].read_text(encoding="utf-8")
            self.assertIn("lessons:", card)
            # 归档的是最旧的一条预置任务，其 lessons 经防御性脱敏
            self.assertIn("失败路径: 连接 [已脱敏目标] 超时", card)
            self.assertNotIn("10.0.0.0", card)
            # 新任务的 lessons 保留在热记忆中
            stored = json.loads(memory_file.read_text(encoding="utf-8"))
            self.assertEqual(stored["missions"][-1]["lessons"], [
                "成功路径: Nginx 可利用 CVE-2024-99999",
            ])


# ── 来源: test_agentic_memory_query.py — P1 长期记忆检索增强回归测试（c5ca9b2b 复盘）。 ──
#    
#    覆盖 query_experience 的包含匹配与种子经验可查询性：
#    - 大小写不敏感、双向包含匹配命中 techniques 键（精确匹配为特例不回退）；
#    - 种子 UPX 手册能被 "UPX"/"upx unpacking" 等查询命中；
#    - 无关服务查询不受影响。
#    
#    真实记忆文件不可在测试中改写：用 patch 替换 _load 的返回值。

_SEED_TECHNIQUES = {
    "UPX 加壳/脱壳": [
        {
            "cve": "UPX 头篡改处置：恢复节名 UPX0/UPX1/UPX2 与 UPX! 魔数后重试 upx -d",
            "timestamp": "2026-08-27T12:00:00",
            "success": True,
        }
    ],
    "Apache 2.4.49": [
        {"cve": "CVE-2021-41773", "timestamp": "2026-01-01", "success": True}
    ],
}

_SEED_MISSIONS = [
    {
        "timestamp": "2026-08-27T12:00:00",
        "target": "[本地文件样本]",
        "goal": "UPX 加壳逆向",
        "plan": "UPX unpacking / UPX 脱壳：修复头部后手动脱壳",
        "attack_chain": [],
        "success": False,
        "summary": "upx -d 报 CantUnpackException 时修复节名与魔数后重试",
        "flag": None,
    }
]

class QueryExperienceContainmentTest(unittest.TestCase):
    def _query(self, service: str):
        data = {"missions": _SEED_MISSIONS, "techniques": _SEED_TECHNIQUES}
        with patch.object(AgenticMemory, "_load", return_value=data):
            return AgenticMemory.query_experience(service=service)

    def test_exact_key_match_still_works(self) -> None:
        result = self._query("Apache 2.4.49")
        self.assertEqual(len(result["known_exploits"]), 1)
        self.assertEqual(result["known_exploits"][0]["cve"], "CVE-2021-41773")

    def test_case_insensitive_containment_hits_seeded_manual(self) -> None:
        for query in ("UPX", "upx", "upx 加壳"):
            result = self._query(query)
            self.assertEqual(len(result["known_exploits"]), 1, query)
            self.assertIn("UPX 头篡改处置", result["known_exploits"][0]["cve"])

    def test_query_containing_key_hits(self) -> None:
        # 查询词包含键（查询更具体）也应命中
        result = self._query("如何做 UPX 加壳/脱壳 手动脱壳")
        self.assertEqual(len(result["known_exploits"]), 1)

    def test_unrelated_service_not_matched(self) -> None:
        result = self._query("nginx 1.20")
        self.assertEqual(result["known_exploits"], [])
        # 未命中时 related_missions 按 plan 子串匹配，不应误中种子任务
        self.assertEqual(result["related_missions"], [])

    def test_related_missions_matched_by_plan_substring(self) -> None:
        result = self._query("UPX unpacking")
        self.assertEqual(len(result["related_missions"]), 1)
        formatted = AgenticMemory._format_experience(result, "UPX unpacking")
        self.assertIn("CantUnpackException", formatted)

    def test_formatted_miss_keeps_guidance(self) -> None:
        result = self._query("nginx 1.20")
        formatted = AgenticMemory._format_experience(result, "nginx 1.20")
        self.assertIn("未找到", formatted)


# ── 来源: test_memory_loop.py — 记忆闭环测试：脱敏、techniques 放宽、lessons 注入、打分检索、损坏恢复。 ──
#    
#    不触碰真实 .LongMemory 文件——通过 monkeypatch 重定向 _MEMORY_FILE。

def _isolated_memory(missions: list[dict], techniques: dict | None = None):
    """把 AgenticMemory 的存储重定向到临时文件并返回路径。"""
    tmp = tempfile.mkdtemp(prefix="lingshu-memory-test-")
    path = Path(tmp) / "agentic_memory.json"
    path.write_text(json.dumps(
        {"missions": missions, "techniques": techniques or {}},
        ensure_ascii=False), encoding="utf-8")
    return path

FLAG = "flag{secret_flag_value}"
MISSIONS = [
    {
        "timestamp": "2026-10-01T10:00:00",
        "target": "10.1.2.3",
        "goal": "Apache 中间件渗透评估 http://vuln.example.com",
        "plan": "侦察 Apache 路径穿越",
        "attack_chain": [{"service": "Apache 2.4.49", "cve": "CVE-2021-41773",
                          "objective": "路径穿越读取"}],
        "success": True,
        "summary": "利用路径穿越确认信息泄露",
        "flag": FLAG,
        "lessons": ["方法失效: 路径穿越需开启 cgi 模块才可 RCE，普通部署仅文件读取"],
    },
    {
        "timestamp": "2026-10-02T11:00:00",
        "target": "10.4.5.6",
        "goal": "UPX 加壳逆向分析",
        "plan": "脱壳后 strings 提取",
        "attack_chain": [{"technique": "UPX 脱壳", "objective": "静态分析"}],
        "success": True,
        "summary": "upx -d 后直接 strings 命中 flag 特征",
        "flag": None,
        "lessons": [],
    },
]

class SanitizeTest(unittest.TestCase):
    def test_format_experience_never_leaks_flag_or_raw_target(self) -> None:
        path = _isolated_memory(MISSIONS)
        with mock.patch.object(am, "_MEMORY_FILE", str(path)):
            text = am._format_experience(am.query_experience(service=None), "")
            self.assertNotIn(FLAG, text)
            self.assertNotIn("10.1.2.3", text)
            self.assertIn("Apache", text)          # 技术词保留

    def test_format_experience_service_branch_sanitized(self) -> None:
        path = _isolated_memory(MISSIONS)
        with mock.patch.object(am, "_MEMORY_FILE", str(path)):
            text = am._format_experience(
                am.query_experience(service="Apache 2.4.49"), "Apache 2.4.49")
            self.assertNotIn(FLAG, text)
            self.assertNotIn("vuln.example.com", text)

class TechniquesWidenTest(unittest.TestCase):
    def test_technique_only_step_is_recorded(self) -> None:
        # 旧逻辑要求 service+cve 同键；technique-only 步骤此前不落 techniques
        path = _isolated_memory([])
        with mock.patch.object(am, "_MEMORY_FILE", str(path)):
            am.save_mission(
                target="1.1.1.1", goal="g", plan="p",
                attack_chain=[{"technique": "UPX 脱壳", "objective": "静态分析"}],
                success=True, summary="s",
            )
            data = json.loads(path.read_text(encoding="utf-8"))
        self.assertTrue(any("UPX" in key for key in data["techniques"]))

    def test_cve_only_step_is_recorded(self) -> None:
        path = _isolated_memory([])
        with mock.patch.object(am, "_MEMORY_FILE", str(path)):
            am.save_mission(
                target="1.1.1.1", goal="g", plan="p",
                attack_chain=[{"cve": "CVE-2021-41773", "objective": "穿越"}],
                success=True, summary="s",
            )
            data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(len(data["techniques"]), 1)

class ExperienceHintTest(unittest.TestCase):
    def test_hint_includes_lessons_and_no_flag(self) -> None:
        path = _isolated_memory(MISSIONS)
        with mock.patch.object(am, "_MEMORY_FILE", str(path)):
            hint = am.get_experience_hint()
        self.assertIn("历史失败教训", hint)
        self.assertIn("cgi", hint)
        self.assertNotIn(FLAG, hint)
        self.assertNotIn("10.1.2.3", hint)

    def test_hint_empty_memory_returns_empty(self) -> None:
        path = _isolated_memory([])
        with mock.patch.object(am, "_MEMORY_FILE", str(path)):
            self.assertEqual(am.get_experience_hint(), "")

class ScoringTest(unittest.TestCase):
    def test_token_overlap_matches_paraphrased_mission(self) -> None:
        # 措辞不同但技术重叠（旧 plan 包含匹配命中不了）
        missions = [{
            "timestamp": "2026-10-03T09:00:00", "target": "10.9.9.9",
            "goal": "对 shiro 反序列化利用评估",
            "plan": "shiro key 爆破与利用",
            "attack_chain": [], "success": False,
            "summary": "shiro rememberme cookie 反序列化", "flag": None,
        }]
        path = _isolated_memory(missions)
        with mock.patch.object(am, "_MEMORY_FILE", str(path)):
            result = am.query_experience(service="shiro 反序列化")
        self.assertEqual(len(result["related_missions"]), 1)

    def test_no_overlap_excluded(self) -> None:
        path = _isolated_memory(MISSIONS)
        with mock.patch.object(am, "_MEMORY_FILE", str(path)):
            result = am.query_experience(service="windows 域渗透 kerberos")
        self.assertEqual(result["related_missions"], [])

class CorruptionRecoveryTest(unittest.TestCase):
    def test_corrupt_file_isolated_with_warning(self) -> None:
        tmp = tempfile.mkdtemp(prefix="lingshu-memory-corrupt-")
        path = Path(tmp) / "agentic_memory.json"
        path.write_text("{ broken json !!!", encoding="utf-8")
        with mock.patch.object(am, "_MEMORY_FILE", str(path)):
            with mock.patch("builtins.print") as printed:
                data = am._load()
        self.assertEqual(data, {"missions": [], "techniques": {}})
        warnings = [str(call.args[0]) for call in printed.call_args_list
                    if str(call.args[0]).startswith("[memory]")]
        self.assertEqual(len(warnings), 1)
        quarantined = list(Path(tmp).glob("agentic_memory.json.corrupt.*"))
        self.assertEqual(len(quarantined), 1)
        self.assertFalse(path.exists())   # 原文件已移走
