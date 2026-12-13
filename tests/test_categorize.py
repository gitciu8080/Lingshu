"""题型分类（合并自 2 个历史测试文件）。

本文件由分批测试整合生成：各组用例保持原样，仅合并 import 与顶层命名，
重名符号以 `<来源模块>__<原名>` 前缀区分。
"""
from __future__ import annotations

from Tools.target import TargetSpec, normalize_target
from Tools.target import normalize_target
from agent.categorize import (
    CategoryDecision,
    _REMOTE_SERVICE_RE,
    classify,
    evaluate_reclassification,
    extract_recon_signals,
    reclassify,
)
from agent.categorize import (
    CategoryDecision,
    _keyword_matches,
    classify,
    reclassify,
)
from pathlib import Path
import tempfile
import unittest


# ── 来源: test_categorize_fix.py — 分类修复测试：词边界、扩展名强信号、Recon 后重分类。 ──
#    
#    覆盖计划验收项：
#    - 分类测试：附件路径中的 aicreate 不再命中 AI；RSA、PE、ELF、PCAP
#      和 Web 题正确路由。

def _zip_file(name: str) -> Path:
    path = Path(tempfile.mkdtemp(prefix="lingshu-cat-")) / name
    path.write_bytes(b"PKfake")
    return path

def _target(kind: str, path: str | None = None) -> TargetSpec:
    if path is not None:
        spec = normalize_target(path)
        return spec
    return normalize_target("127.0.0.1")

class KeywordBoundaryTest(unittest.TestCase):
    def test_ai_does_not_match_aicreate(self) -> None:
        self.assertFalse(_keyword_matches("ai", "aicreate challenge"))
        self.assertFalse(_keyword_matches("ai", "attach/aicreate/arena"))

    def test_ai_matches_standalone_word(self) -> None:
        self.assertTrue(_keyword_matches("ai", "ai model attack"))
        self.assertTrue(_keyword_matches("ai", "对抗样本 ai"))

    def test_rsa_matches_and_des_word_boundary(self) -> None:
        self.assertTrue(_keyword_matches("rsa", "rsa 公钥"))
        self.assertFalse(_keyword_matches("des", "desktop"))
        self.assertTrue(_keyword_matches("des", "des 加密"))

    def test_long_keywords_still_substring(self) -> None:
        self.assertTrue(_keyword_matches("prompt injection", "prompt injection 攻击"))
        self.assertTrue(_keyword_matches("reverse engineering", "reverse engineering 题"))

class ClassifyRoutingTest(unittest.TestCase):
    def test_attachment_path_with_aicreate_not_ai(self) -> None:
        """附件路径含 aicreate 不应命中 ai-ml（词边界修复）。"""
        goal = "分析附件并恢复数据"
        manifest = {"file_count": 1, "total_bytes": 10, "files": ["data.bin"]}
        path = Path(tempfile.mkdtemp()) / "aicreate" / "arena" / "challenge.zip"
        path.parent.mkdir(parents=True)
        path.write_bytes(b"PK")
        spec = normalize_target(str(path))
        decision = classify(spec, goal, manifest)
        self.assertNotEqual(decision.primary, "ai-ml")

    def test_rsa_routes_to_crypto(self) -> None:
        path = _zip_file("rsa_challenge.zip")
        spec = normalize_target(str(path))
        manifest = {"file_count": 2, "total_bytes": 100,
                    "files": ["flag.enc", "pub.pem", "task.py"]}
        decision = classify(spec, "分析 RSA 并解密", manifest)
        self.assertEqual(decision.primary, "crypto")

    def test_elf_without_remote_routes_to_reverse(self) -> None:
        # ELF 条件归属：.elf 文件且无远程服务线索 → reverse（纯静态逆向）
        path = _zip_file("elf_challenge.zip")
        spec = normalize_target(str(path))
        manifest = {"file_count": 1, "total_bytes": 200,
                    "files": ["challenge.elf"]}
        decision = classify(spec, "分析程序", manifest)
        self.assertEqual(decision.primary, "reverse")

    def test_elf_with_remote_service_routes_to_pwn(self) -> None:
        # ELF + nc 远程服务线索 → pwn（二进制利用）
        path = _zip_file("pwn_challenge.zip")
        spec = normalize_target(str(path))
        manifest = {"file_count": 1, "total_bytes": 200,
                    "files": ["challenge.elf"]}
        decision = classify(spec, "分析程序并打通 nc 10.0.0.5 9999 远程服务", manifest)
        self.assertEqual(decision.primary, "pwn")

    def test_elf_magic_after_recon_routes_to_reverse(self) -> None:
        """无扩展名 ELF：初始 unknown，Recon 的 file 魔法输出后 reclassify 到 reverse。"""
        path = _zip_file("elf_challenge.zip")
        spec = normalize_target(str(path))
        manifest = {"file_count": 1, "total_bytes": 200, "files": ["challenge"]}
        initial = classify(spec, "分析程序", manifest)
        self.assertNotEqual(initial.primary, "pwn")  # 初始无 ELF 证据

        decision = reclassify(
            initial,
            ["challenge: ELF 64-bit LSB executable, x86-64"],
        )
        self.assertEqual(decision.primary, "reverse")

    def test_elf_magic_with_remote_after_recon_routes_to_pwn(self) -> None:
        """ELF 魔法 + 报告中的远程服务地址 → reclassify 到 pwn。"""
        path = _zip_file("pwn_challenge.zip")
        spec = normalize_target(str(path))
        manifest = {"file_count": 1, "total_bytes": 200, "files": ["challenge"]}
        initial = classify(spec, "分析程序", manifest)
        decision = reclassify(
            initial,
            [
                "challenge: ELF 64-bit LSB executable, x86-64",
                "题面提示：nc 192.168.1.10 8888 连接远程服务",
            ],
        )
        self.assertEqual(decision.primary, "pwn")

    def test_pcap_routes_to_forensics(self) -> None:
        path = _zip_file("pcap_task.zip")
        spec = normalize_target(str(path))
        manifest = {"file_count": 3, "total_bytes": 300,
                    "files": ["capture.pcapng", "README.txt"]}
        decision = classify(spec, "分析网络流量", manifest)
        self.assertEqual(decision.primary, "forensics")

    def test_memory_dump_routes_to_forensics(self) -> None:
        path = _zip_file("memory_task.zip")
        spec = normalize_target(str(path))
        manifest = {
            "file_count": 2,
            "total_bytes": 4096,
            "files": ["host-memory.dmp", "notes.txt"],
        }
        decision = classify(spec, "分析附件并恢复取证证据", manifest)
        self.assertEqual(decision.primary, "forensics")

    def test_web_goal_routes_to_web(self) -> None:
        spec = normalize_target("http://10.0.0.1:8080")
        decision = classify(spec, "枚举 HTTP 路由并验证 Web 漏洞")
        self.assertEqual(decision.primary, "web")

    def test_pe_routes_to_reverse(self) -> None:
        path = _zip_file("pe_task.zip")
        spec = normalize_target(str(path))
        manifest = {"file_count": 1, "total_bytes": 400,
                    "files": ["crackme.exe"]}
        decision = classify(spec, "分析程序", manifest)
        self.assertEqual(decision.primary, "reverse")

class ReclassifyTest(unittest.TestCase):
    def test_recon_evidence_uses_word_boundary(self) -> None:
        """Recon 证据含 aicreate 路径不命中 ai-ml。"""
        previous = CategoryDecision(
            primary="unknown", secondary=[], confidence=0.0,
            scores={}, evidence=[], stage="initial",
        )
        decision = reclassify(
            previous,
            ["解压路径 /tmp/attach/aicreate/arena 下的文件"],
        )
        self.assertNotEqual(decision.primary, "ai-ml")

    def test_recon_evidence_can_promote_category(self) -> None:
        previous = CategoryDecision(
            primary="unknown", secondary=[], confidence=0.0,
            scores={"web": 0.5}, evidence=["初始无结论"], stage="initial",
        )
        decision = reclassify(
            previous,
            ["目标开放 80 端口，返回 HTTP 响应，存在 SQL 注入点 sqli"],
        )
        self.assertEqual(decision.primary, "web")


# ── 来源: test_category_rules.py — ELF 归属规则测试：pwn 需远程服务线索，纯 ELF 归 reverse。 ──
#    
#    领域规则（CTF 惯例）：
#    - pwn = ELF ∧ 远程服务（nc host port / 远程地址等连接方式）
#    - reverse = 单纯一个 ELF，无远程服务
#    辅助偏置：libc/ld 附件 → 偏 pwn；UPX/壳/license/序列号 → 偏 reverse。

def _zip(name: str) -> Path:
    path = Path(tempfile.mkdtemp(prefix="lingshu-elf-")) / name
    path.write_bytes(b"PKfake")
    return path

def _spec(name: str):
    return normalize_target(str(_zip(name)))

ELF_MAGIC_REPORT = "challenge: ELF 64-bit LSB executable, x86-64, dynamically linked"

class RemoteServicePatternTest(unittest.TestCase):
    def test_patterns(self) -> None:
        hits = [
            "nc 1.2.3.4 8888",
            "ncat challenge.ctf.pro 9999",
            "请连接远程服务器 10.0.0.5:6666 执行攻击",
            "remote service provided",
            "telnet 10.1.1.1:2345",
        ]
        for text in hits:
            self.assertIsNotNone(
                _REMOTE_SERVICE_RE.search(text.lower()), text,
            )
        misses = [
            "这是一个 flag calculator 程序",
            "分析程序逻辑并还原算法",
            "web 服务 http://10.0.0.1:8080 存在注入",
        ]
        for text in misses:
            self.assertIsNone(_REMOTE_SERVICE_RE.search(text.lower()), text)

class ElfAttributionTest(unittest.TestCase):
    def test_plain_elf_routes_to_reverse(self) -> None:
        """纯 ELF 附件（无远程线索）→ reverse。"""
        decision = classify(
            _spec("time-travel.zip"),
            "获取本题 Flag，仅测试本题环境和附件。This flag calculator.",
            {"file_count": 1, "total_bytes": 500, "files": ["challenge"]},
        )
        self.assertEqual(decision.primary, "unknown")  # 初始无 ELF 证据

        decision = reclassify(decision, [ELF_MAGIC_REPORT])
        self.assertEqual(decision.primary, "reverse")
        self.assertGreater(decision.scores.get("reverse", 0), decision.scores.get("pwn", 0))

    def test_elf_with_nc_routes_to_pwn(self) -> None:
        """ELF + nc 远程服务 → pwn。"""
        decision = classify(
            _spec("pwn_two.zip"),
            "打通 nc 192.168.1.10 8888 远程服务获取 Flag",
            {"file_count": 1, "total_bytes": 500, "files": ["challenge.elf"]},
        )
        self.assertEqual(decision.primary, "pwn")

    def test_libc_attachment_biases_pwn(self) -> None:
        """ELF + libc 附件 → pwn 偏置胜出。"""
        decision = classify(
            _spec("heap.zip"),
            "分析程序",
            {"file_count": 2, "total_bytes": 2000,
             "files": ["challenge.elf", "libc.so.6"]},
        )
        self.assertEqual(decision.primary, "pwn")

    def test_packer_keywords_bias_reverse(self) -> None:
        """ELF + 加壳/license 词 → reverse 偏置加强。"""
        decision = classify(
            _spec("crack.zip"),
            "分析加壳程序并找出注册码",
            {"file_count": 1, "total_bytes": 500, "files": ["challenge.elf"]},
        )
        self.assertEqual(decision.primary, "reverse")
        self.assertGreaterEqual(
            decision.scores.get("reverse", 0), 10 + 6,
        )

class ReconSignalAttributionTest(unittest.TestCase):
    def test_plain_elf_report_yields_reverse_signal(self) -> None:
        signals = extract_recon_signals([ELF_MAGIC_REPORT])
        elf = [s for s in signals if "ELF" in s.content]
        self.assertTrue(elf)
        self.assertEqual(elf[0].category, "reverse")

    def test_elf_with_remote_yields_pwn_signal(self) -> None:
        signals = extract_recon_signals([
            ELF_MAGIC_REPORT,
            "题面提供远程实例：nc 1.2.3.4 9999",
        ])
        elf = [s for s in signals if "ELF" in s.content]
        self.assertTrue(elf)
        self.assertEqual(elf[0].category, "pwn")

class ReclassificationThresholdTest(unittest.TestCase):
    def test_pwn_reverse_flips_with_3_point_lead(self) -> None:
        """pwn↔reverse 互翻门槛放宽为 3 分。

        previous pwn=7，新证据纯 ELF → reverse +10（含 Recon 关键词小加成），
        reverse 领先 3~5 分之间：旧 5 分门槛会拒绝，新 3 分门槛应接受。
        """
        previous = CategoryDecision(
            primary="pwn", secondary=[], confidence=0.6,
            scores={"pwn": 7.0}, evidence=[], stage="post_recon",
        )
        result = evaluate_reclassification(
            previous, [ELF_MAGIC_REPORT], seen_evidence_fingerprints=set(),
        )
        self.assertEqual(result.candidate.primary, "reverse")
        self.assertTrue(result.accepted, f"领先 3~5 分应接受翻转: {result.reason}")

    def test_pwn_reverse_tie_follows_new_evidence(self) -> None:
        """平分时由新证据方向决定（reverse 按排序胜出并可翻转）。"""
        previous = CategoryDecision(
            primary="pwn", secondary=[], confidence=0.6,
            scores={"pwn": 10.0}, evidence=[], stage="post_recon",
        )
        result = evaluate_reclassification(
            previous, [ELF_MAGIC_REPORT], seen_evidence_fingerprints=set(),
        )
        self.assertEqual(result.candidate.primary, "reverse")

    def test_other_categories_still_need_5_point_lead(self) -> None:
        """web→crypto 等其他类别对维持 5 分门槛。"""
        previous = CategoryDecision(
            primary="web", secondary=[], confidence=0.6,
            scores={"web": 8.0}, evidence=[], stage="post_recon",
        )
        # crypto 强信号 +8 → crypto 8.x vs web 8：领先远不足 5 分 → 拒绝
        result = evaluate_reclassification(
            previous,
            ["发现 BEGIN RSA PRIVATE KEY 密钥材料"],
            seen_evidence_fingerprints=set(),
        )
        if result.candidate.primary == "crypto":
            self.assertFalse(result.accepted, "领先不足 5 分应拒绝")

class A8f4bc98ReplayTest(unittest.TestCase):
    """复盘真实会话 a8f4bc98（逆向题被误判 pwn 20.5 : reverse 1.0）。"""

    def test_replay_time_travel_challenge(self) -> None:
        goal = (
            "获取本题 Flag，仅测试本题环境和附件。输出精确 Flag，不调用平台提交接口。"
            "time-travel This flag calculator has been running for a while..."
        )
        decision = classify(
            _spec("time-travel.zip"), goal,
            {"file_count": 1, "total_bytes": 500, "files": ["challenge"]},
        )
        decision = reclassify(decision, [ELF_MAGIC_REPORT])
        self.assertEqual(decision.primary, "reverse")
        self.assertNotIn("pwn", decision.scores)  # pwn 不再白得 ELF 分
