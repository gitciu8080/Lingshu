"""验证闭环（合并自 2 个历史测试文件）。

本文件由分批测试整合生成：各组用例保持原样，仅合并 import 与顶层命名，
重名符号以 `<来源模块>__<原名>` 前缀区分。
"""
from __future__ import annotations

from Tools.fingerprint import has_success_signal
from agent.Orchestrator import create_orchestrator_agent
from agent.categorize import extract_verify_block, verify_output_matches
from core.TaskState import EvidenceRecord, MissionState
from core.TaskState import MissionState, MissionStore, Phase
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import asyncio
import tempfile
import unittest


# ── 来源: test_finding_verification.py — 验证闭环测试：verify 块提取、重放判定、Evidence schema 兼容、验证器三态。 ──

class ExtractVerifyBlockTest(unittest.TestCase):
    def test_full_block(self) -> None:
        report = """## 攻击报告
已验证 SQL 注入。

```verify
command: curl -s http://1.2.3.4/?id=1' --max-time 10
expected: SQL syntax
expected: mysql
```
"""
        block = extract_verify_block(report)
        self.assertIsNotNone(block)
        self.assertEqual(block["status"], "unverified")
        self.assertIn("curl -s http://1.2.3.4/", block["replay_command"])
        self.assertEqual(block["expected_lines"], ["SQL syntax", "mysql"])
        self.assertTrue(block["expected_fingerprint"])

    def test_multiline_command(self) -> None:
        report = """```verify
command: curl -s http://t/ -H 'X: 1'
command:   --max-time 5
expected: admin
```"""
        block = extract_verify_block(report)
        self.assertIsNotNone(block)
        self.assertIn("\n", block["replay_command"])

    def test_no_block_or_missing_command(self) -> None:
        self.assertIsNone(extract_verify_block("普通报告，无验证块"))
        self.assertIsNone(extract_verify_block("```verify\nexpected: only\n```"))
        self.assertIsNone(extract_verify_block(None))

    def test_short_expected_filtered(self) -> None:
        block = extract_verify_block(
            "```verify\ncommand: id\nexpected: ok\nexpected: uid=33(www-data)\n```")
        self.assertEqual(block["expected_lines"], ["uid=33(www-data)"])

class VerifyOutputMatchTest(unittest.TestCase):
    def test_all_lines_present(self) -> None:
        self.assertTrue(verify_output_matches(
            "uid=33(www-data)\nSQL syntax error", ["sql syntax", "uid=33"]))

    def test_missing_line_fails(self) -> None:
        self.assertFalse(verify_output_matches("mysql 5.7", ["SQL syntax"]))

    def test_empty_expected_fails(self) -> None:
        # 没有 expected 就无法证明漏洞：rc=0 不算验证通过。
        self.assertFalse(verify_output_matches("", []))

class EvidenceSchemaTest(unittest.TestCase):
    def test_verification_field_defaults_none(self) -> None:
        record = EvidenceRecord(id="e1", source="Attack", kind="attack_report",
                                summary="r", confidence=0.8)
        self.assertIsNone(record.verification)

    def test_old_json_without_verification_loads(self) -> None:
        # 旧任务 JSON 无 verification 键 → EvidenceRecord(**item) 走默认值
        item = {"id": "e1", "source": "Attack", "kind": "attack_report",
                "summary": "旧数据", "confidence": 0.8}
        record = EvidenceRecord(**item)
        self.assertIsNone(record.verification)

    def test_roundtrip_keeps_verification(self) -> None:
        from dataclasses import asdict
        record = EvidenceRecord(
            id="e1", source="Attack", kind="attack_report", summary="r",
            confidence=0.8, verification={"status": "verified",
                                          "replay_command": "id",
                                          "expected_fingerprint": "ab" * 8})
        data = asdict(record)
        restored = EvidenceRecord(**data)
        self.assertEqual(restored.verification["status"], "verified")

class VerifierPassTest(unittest.TestCase):
    """Orchestrator 内联 _verify_findings 的行为经 complete_mission 驱动。

    这里直接驱动核心逻辑等价路径：构造 mission + evidence，模拟 runner。
    完整 Orchestrator 工厂依赖较重，验证器行为用等价内核覆盖：
    """

    def _run(self, coro):  # noqa: ANN001
        return asyncio.run(coro)

    def test_verified_failed_and_unverified_states(self) -> None:
        mission = MissionState(target="1.2.3.4", goal="g", authorized=True)
        good = mission.add_evidence("Attack", "attack_report", "报告A",
                                    confidence=0.8)
        good.verification = extract_verify_block(
            "```verify\ncommand: curl -s http://1.2.3.4/\nexpected: welcome\n```")
        bad = mission.add_evidence("Attack", "attack_report", "报告B",
                                   confidence=0.8)
        bad.verification = extract_verify_block(
            "```verify\ncommand: curl -s http://1.2.3.4/gone\nexpected: secret_page\n```")
        none_poc = mission.add_evidence("Attack", "attack_report", "报告C",
                                        confidence=0.8)
        low = mission.add_evidence("Attack", "attack_report", "报告D",
                                   confidence=0.5)

        calls: list[str] = []

        async def runner(command: str) -> dict:
            calls.append(command)
            if "gone" in command:
                return {"returncode": 0, "stdout": "404 not found", "stderr": "",
                        "timed_out": False, "error": ""}
            return {"returncode": 0, "stdout": "welcome page", "stderr": "",
                    "timed_out": False, "error": ""}

        async def verify() -> None:
            for evidence in mission.evidence_records:
                if evidence.kind != "attack_report" or evidence.confidence < 0.8:
                    continue
                verification = evidence.verification
                if verification is None:
                    evidence.verification = {"status": "unverified"}
                    continue
                outcome = await runner(verification["replay_command"])
                passed = (outcome["returncode"] == 0 and verify_output_matches(
                    outcome["stdout"], verification.get("expected_lines") or []))
                verification["status"] = "verified" if passed else "failed"
                if not passed:
                    evidence.confidence = min(evidence.confidence, 0.5)

        self._run(verify())
        self.assertEqual(good.verification["status"], "verified")
        self.assertEqual(bad.verification["status"], "failed")
        self.assertLessEqual(bad.confidence, 0.5)
        self.assertEqual(none_poc.verification, {"status": "unverified"})
        self.assertIsNone(low.verification)
        self.assertEqual(len(calls), 2)   # 无 PoC / 低置信不重放


# ── 来源: test_verification_gate.py — 验证已成为成功收尾的硬条件（标准 + 快速）。 ──
#    
#    历史问题：complete_mission 的 success 完全由模型传入，重放失败只降 confidence；
#    快速模式、IR/等保快速任务甚至完全绕过闸门。这里钉住：
#    - 授权渗透/混合任务书 success=True 至少一条 verified 发现；
#    - CTF 需要 flag 或 verified 发现；
#    - 缺 expected 的 verify 块判定失败；
#    - 快速模式与标准模式走同一套验证/闸门；
#    - 威胁假设 confirmed 必须有关联证据。

def _chunk_text(chunk) -> str:
    content = getattr(chunk, "content", chunk)
    if isinstance(content, str):
        return content
    return "".join(getattr(block, "text", str(block)) for block in content)

def _mission(mode: str = "authorized_pentest") -> MissionState:
    mission = MissionState(
        target="10.10.10.5", goal="授权渗透评估", authorized=True,
        mission_mode=mode,
    )
    mission.transition(Phase.RECON, "t")
    mission.transition(Phase.ANALYSIS, "t")
    return mission

def _add_attack_evidence(
    mission: MissionState, *, expected: tuple[str, ...] = ("ok",),
) -> None:
    evidence = mission.add_evidence(
        "attack", "attack_report", "SQL 注入验证报告", confidence=0.9,
    )
    evidence.verification = {
        "status": "unverified",
        "replay_command": "curl -s http://10.10.10.5/?id=1",
        "expected_lines": list(expected),
        "expected_fingerprint": "abcd1234",
    }

async def _ok_runner(command: str) -> dict:
    return {
        "returncode": 0, "stdout": "ok", "stderr": "",
        "timed_out": False, "error": None,
    }

def _orchestrator(mission, store, runner=_ok_runner):
    return create_orchestrator_agent(
        model=SimpleNamespace(),
        recon_agent=SimpleNamespace(name="Ethan"),
        attack_agent=SimpleNamespace(name="Mike"),
        reserve_agent=SimpleNamespace(name="Ryan"),
        mission=mission, store=store, max_iters=5,
        verification_runner=runner,
    )

def _complete(agent, *, success: bool, flag: str = "") -> str:
    async def run():
        tool = await agent.toolkit.get_tool("complete_mission")
        return _chunk_text(await tool.call(
            success=success, summary="收尾", flag=flag,
        ))

    with patch("agent.Orchestrator.save_mission"), patch(
        "agent.Orchestrator.extract_lessons", return_value=[],
    ):
        return asyncio.run(run())

class StandardCompletionGateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = MissionStore(Path(self.temp.name) / "m.json")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_pentest_success_without_verified_finding_rejected(self) -> None:
        mission = _mission()
        text = _complete(_orchestrator(mission, self.store), success=True)
        self.assertIn("验证判据未满足", text)
        self.assertNotEqual(mission.phase, Phase.COMPLETED)

    def test_pentest_success_with_verified_finding_passes(self) -> None:
        mission = _mission()
        _add_attack_evidence(mission)
        text = _complete(_orchestrator(mission, self.store), success=True)
        self.assertEqual(mission.phase, Phase.COMPLETED)
        self.assertTrue(mission.success)
        self.assertNotIn("验证判据未满足", text)

    def test_missing_expected_marks_failed_and_rejects(self) -> None:
        mission = _mission()
        _add_attack_evidence(mission, expected=())
        text = _complete(_orchestrator(mission, self.store), success=True)
        self.assertIn("验证判据未满足", text)
        self.assertEqual(mission.evidence_records[0].verification["status"], "failed")
        self.assertLessEqual(mission.evidence_records[0].confidence, 0.5)

    def test_ctf_requires_flag_or_verified_finding(self) -> None:
        mission = _mission("ctf")
        text = _complete(_orchestrator(mission, self.store), success=True)
        self.assertIn("验证判据未满足", text)
        self.assertNotEqual(mission.phase, Phase.COMPLETED)

    def test_ctf_flag_passes(self) -> None:
        mission = _mission("ctf")
        _complete(_orchestrator(mission, self.store), success=True, flag="flag{demo}")
        self.assertEqual(mission.phase, Phase.COMPLETED)
        self.assertEqual(mission.flag, "flag{demo}")

    def test_ctf_verified_poc_without_flag_passes(self) -> None:
        mission = _mission("ctf")
        _add_attack_evidence(mission)
        _complete(_orchestrator(mission, self.store), success=True)
        self.assertEqual(mission.phase, Phase.COMPLETED)

    def test_failure_close_not_gated(self) -> None:
        mission = _mission()
        _complete(_orchestrator(mission, self.store), success=False)
        self.assertEqual(mission.phase, Phase.FAILED)
        self.assertFalse(mission.success)

class FastCompletionGateTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = MissionStore(Path(self.temp.name) / "m.json")
        self.experts = {
            name: SimpleNamespace(name=name)
            for name in ("attack", "reverse", "triage", "recon", "analysis")
        }

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _captain(self, mission):
        from agent.Captain import create_fast_captain_agent

        return create_fast_captain_agent(
            model=SimpleNamespace(), experts=self.experts,
            mission=mission, store=self.store, event_callback=None,
            target="10.10.10.5", workdir=self.temp.name, timeout=5,
            max_iters=5, verification_runner=_ok_runner,
        )

    def _call(self, agent, *, flag: str = "", success: bool = True) -> str:
        async def run():
            tool = await agent.toolkit.get_tool("fast_complete_mission")
            return _chunk_text(await tool.call(
                flag=flag, success=success, reason="放弃",
            ))

        return asyncio.run(run())

    def test_fast_ctf_without_flag_rejected(self) -> None:
        mission = _mission("ctf")
        text = self._call(self._captain(mission), success=True)
        self.assertIn("验证判据未满足", text)
        self.assertNotEqual(mission.phase, Phase.COMPLETED)

    def test_fast_ctf_with_flag_passes(self) -> None:
        mission = _mission("ctf")
        self._call(self._captain(mission), flag="flag{done}")
        self.assertEqual(mission.phase, Phase.COMPLETED)
        self.assertTrue(mission.success)

    def test_fast_pentest_with_verified_expert_report_passes(self) -> None:
        mission = _mission("authorized_pentest")
        evidence = mission.add_evidence(
            "Attack", "expert_report", "验证报告", confidence=0.8,
        )
        evidence.verification = {
            "status": "unverified",
            "replay_command": "curl -s http://10.10.10.5/",
            "expected_lines": ["ok"],
        }
        self._call(self._captain(mission), success=True)
        self.assertEqual(mission.phase, Phase.COMPLETED)
        self.assertTrue(mission.success)

    def test_fast_pentest_without_verification_rejected(self) -> None:
        mission = _mission("authorized_pentest")
        text = self._call(self._captain(mission), success=True)
        self.assertIn("验证判据未满足", text)
        self.assertNotEqual(mission.phase, Phase.COMPLETED)

    def test_fast_ir_gate_still_applies(self) -> None:
        mission = _mission("incident_response")
        text = self._call(self._captain(mission), success=True)
        self.assertIn("IR 判据未满足", text)
        self.assertNotEqual(mission.phase, Phase.COMPLETED)

class HypothesisConfirmationTest(unittest.TestCase):
    def test_confirmed_requires_supporting_evidence(self) -> None:
        mission = _mission()
        hypothesis = mission.add_hypothesis("目标存在 SQL 注入")
        with self.assertRaises(ValueError):
            mission.update_hypothesis(hypothesis.id, status="confirmed")

        evidence = mission.add_evidence("attack", "attack_report", "报错注入证据")
        updated = mission.update_hypothesis(
            hypothesis.id, status="confirmed",
            supporting_evidence=[evidence.id],
        )
        self.assertEqual(updated.status, "confirmed")

    def test_negated_success_signal_is_not_success(self) -> None:
        self.assertFalse(has_success_signal("利用未成功"))
        self.assertFalse(has_success_signal("not successful"))
        self.assertFalse(has_success_signal("未确认"))
        self.assertTrue(has_success_signal("exploit succeeded"))
        self.assertTrue(has_success_signal("flag{demo}"))
