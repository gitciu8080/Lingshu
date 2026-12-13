"""IR 计划阶段：Brain 提示词与 SubmitPlan 校验必须一致。"""
from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path

from core.TaskState import MissionState, MissionStore
from Tools.Plan import allowed_plan_phases, create_submit_plan_tool


def _ir_items() -> list[dict]:
    return [
        {"id": 1, "content": "证据保全", "phase": "ir_identification"},
        {"id": 2, "content": "研判定位", "phase": "ir_identification"},
        {"id": 3, "content": "遏制评估", "phase": "ir_containment"},
        {"id": 4, "content": "根除验证", "phase": "ir_eradication"},
        {"id": 5, "content": "收尾", "phase": "complete"},
    ]


class PlanPhaseContractTest(unittest.TestCase):
    def test_ir_mission_accepts_ir_phases(self) -> None:
        mission = MissionState(
            target="10.8.128.122", goal="排查入侵", authorized=True,
            mission_mode="incident_response",
        )
        with tempfile.TemporaryDirectory() as temp:
            tool = create_submit_plan_tool(
                mission, MissionStore(Path(temp) / "m.json"),
            )
        text = asyncio.run(tool.call(items=_ir_items())).content[0].text
        self.assertIn("已提交", text)
        self.assertEqual(
            [item["phase"] for item in mission.plan_items],
            ["ir_identification", "ir_identification", "ir_containment",
             "ir_eradication", "complete"],
        )

    def test_non_ir_mission_rejects_ir_phases(self) -> None:
        mission = MissionState(
            target="10.0.0.5", goal="渗透", authorized=True,
            mission_mode="authorized_pentest",
        )
        with tempfile.TemporaryDirectory() as temp:
            tool = create_submit_plan_tool(
                mission, MissionStore(Path(temp) / "m.json"),
            )
        text = asyncio.run(tool.call(items=_ir_items())).content[0].text
        self.assertIn("非法", text)
        self.assertFalse(mission.plan_items)

    def test_allowed_phases_by_mode(self) -> None:
        ir = MissionState(target="x", goal="y", authorized=True,
                          mission_mode="incident_response")
        pt = MissionState(target="x", goal="y", authorized=True,
                          mission_mode="authorized_pentest")
        self.assertIn("ir_eradication", allowed_plan_phases(ir))
        self.assertNotIn("ir_eradication", allowed_plan_phases(pt))
        self.assertIn("post_exploitation", allowed_plan_phases(pt))


class BrainPromptPhaseTest(unittest.TestCase):
    def test_ir_brain_prompt_uses_ir_phases(self) -> None:
        from agent.Brain import BRAIN_SYS_PROMPT

        # 模板的「输出格式」段保持渗透五阶段枚举，IR 替换在 create_brain_agent
        # 内完成（IR 计划主线段落本来就会提到 ir_* 名词，不能拿它做判据）
        self.assertIn(
            "recon / analysis / exploitation / post_exploitation / complete",
            BRAIN_SYS_PROMPT,
        )

    def test_item_mode_substitution_still_hits(self) -> None:
        # item 模式替换串含阶段枚举：顺序错（先 item 后 IR）会失配
        from agent.Brain import BRAIN_SYS_PROMPT

        pentest = "recon / analysis / exploitation / post_exploitation / complete"
        ir = "ir_identification / ir_containment / ir_eradication / ir_recovery / complete"
        sp = BRAIN_SYS_PROMPT.replace(pentest, ir)
        marker = "ITEM-MODE-OK"
        old = (
            "先用 AddPlan 工具**一次性**提交 4~8 条笼统的结构化计划（不得拆成多次\n"
            "工具调用，执行细节由 Orchestrator 在实施中细化维护）。items 中的 id 从 1\n"
            "连续递增，content 用一句话概括该步要达成什么（不要包含具体命令或参数），phase 只能取值：\n"
            f"{ir}。\n"
            "全部登记完成后，再输出人类可读的计划正文。"
        )
        sp = sp.replace("SubmitPlan", "AddPlan").replace(old, marker)
        self.assertIn(marker, sp)


if __name__ == "__main__":
    unittest.main()
