"""验证已成为成功收尾的硬条件（标准 + 快速）。

历史问题：complete_mission 的 success 完全由模型传入，重放失败只降 confidence；
快速模式、IR/等保快速任务甚至完全绕过闸门。这里钉住：
- 授权渗透/混合任务书 success=True 至少一条 verified 发现；
- CTF 需要 flag 或 verified 发现；
- 缺 expected 的 verify 块判定失败；
- 快速模式与标准模式走同一套验证/闸门；
- 威胁假设 confirmed 必须有关联证据。
"""
from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from agent.Orchestrator import create_orchestrator_agent
from core.TaskState import MissionState, MissionStore, Phase
from Tools.fingerprint import has_success_signal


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


if __name__ == "__main__":
    unittest.main()
