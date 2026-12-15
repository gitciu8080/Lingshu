"""Summary 输入确定性裁剪：原始材料不得进报告素材。

## 为什么（2026-12-15 实测，会话 031e4822 复盘）

PDF 报告第 21 页出现**第二个「四、测试结果」**，内容正是旧报告的第四章
（Recon 报告原文），还夹着 `Welcome to Web_TR1` 这种 HTTP 响应原文。
逐项定位到四个来源：

  1. ``mission.summary`` = 上一次生成的报告全文（43,927 字符）——
     模型看到里面已有完整报告，就原样保留 + 追加新内容；
  2. ``evidence_records[].summary`` = 专家报告全文（43KB）——
     模型整段复制《侦察报告》《Hunt 报告》；
  3. ``action_history`` = 工具调用明细（396KB）——含完整命令与输出原文；
  4. ``failed_paths`` = 失败尝试（96KB）——同样含命令与输出原文。

## 为什么不用提示词

实测：只剔除 summary + 在 SUMMARY.md 里加「禁止粘贴原始材料」硬性约束
→ 报告仍有 **12 个一级章节**（重复依旧）。小模型（deepseek-flash）对
软约束遵守度低，而确定性裁剪是代码层面的，换任何模型都稳定。

本文件锁定裁剪契约。
"""
from __future__ import annotations

import json
import unittest

from core.TaskState import MissionState, Phase


def _ir_mission_with_bulk() -> MissionState:
    """构造一个带大量证据/工具明细的 IR 任务（模拟真实会话）。"""
    mission = MissionState(
        target="10.8.128.122",
        goal="清除 webshell 并加固",
        authorized=True,
        mission_mode="incident_response",
        target_spec={"kind": "network", "host": "10.8.128.122"},
    )
    mission.transition(Phase.IR_IDENTIFICATION, "进入IR")
    # 10 条证据，每条 3KB 正文（真实会话的规模）
    for i in range(10):
        mission.add_evidence(
            "hunt", "hunt_report",
            f"## 侦察报告 {i}\n" + ("详细内容 " * 600),
            category="ir", confidence=0.8,
        )
    # 98 条工具调用明细（每条 ~1KB）
    for i in range(98):
        mission.action_history.append({
            "tool": "scoped_shell",
            "target": "10.8.128.122",
            "command": "sshpass -p '12345' ssh togie@10.8.128.122 'ls -la'",
            "parameters": {"command": "x" * 500},
            "status": "success",
            "result_summary": "y" * 1200,
            "result_valid": True,
            "decision": "execute",
            "created_at": "2026-12-15T15:26:08+08:00",
        })
    # 27 条失败尝试（每条 ~4KB）
    for i in range(27):
        mission.failed_paths.append({
            "action": "z" * 900,
            "tool": "scoped_shell",
            "parameters": {"command": "w" * 1000},
            "failure_type": "environment",
            "failure_reason": "No such file",
            "result": "v" * 2400,
            "resolution": "fallback",
            "retry_count": 0,
            "created_at": "2026-12-15T15:25:54+08:00",
        })
    return mission


class SummaryContextTrimmingTest(unittest.TestCase):
    """`_summary_mission_context` 的裁剪契约。"""

    def _context(self) -> dict:
        from main import _summary_mission_context

        return _summary_mission_context(_ir_mission_with_bulk())

    def test_previous_summary_excluded(self) -> None:
        """上一次生成的报告正文必须排除（否则模型会自我复制）。

        回归：会话 031e4822 重新生成报告时，mission.summary（43,927 字符
        的旧报告）被当作「结构化状态」喂给模型，模型原样保留 + 追加新内容
        → PDF 出现第二个「四、测试结果」。
        """
        from main import _summary_mission_context

        mission = _ir_mission_with_bulk()
        mission.summary = "# 四、测试结果\n\n旧的侦察报告原文 " * 100
        ctx = _summary_mission_context(mission)
        self.assertNotIn(
            "summary", ctx,
            "报告正文是输出不是输入，必须从状态里剔除",
        )

    def test_evidence_body_stripped(self) -> None:
        """证据正文不得进状态——只留元数据 + 200 字符预览。"""
        ctx = self._context()
        evidence = ctx["evidence_records"]
        self.assertEqual(len(evidence), 10)
        for item in evidence:
            self.assertNotIn(
                "summary", item,
                "证据正文必须剥离（否则模型会把它粘贴到报告里）",
            )
            preview = item.get("summary_preview") or ""
            self.assertLessEqual(
                len(preview), 200,
                f"预览超过 200 字符：{len(preview)}",
            )
            # 元数据必须保留（报告要引用 id/source）
            self.assertTrue(item.get("id"))
            self.assertTrue(item.get("source"))

    def test_action_history_trimmed_to_summary(self) -> None:
        """工具明细只留最近 20 条的可审计摘要（无命令/参数/输出原文）。"""
        ctx = self._context()
        history = ctx["action_history"]
        self.assertEqual(len(history), 20)
        self.assertEqual(ctx["action_history_total"], 98)
        for item in history:
            self.assertNotIn("command", item, "命令原文应剥离")
            self.assertNotIn("parameters", item, "参数原文应剥离")
            self.assertNotIn("result_summary", item, "输出原文应剥离")
            # 可审计字段必须保留
            self.assertEqual(item["tool"], "scoped_shell")
            self.assertEqual(item["status"], "success")

    def test_failed_paths_trimmed_to_summary(self) -> None:
        """失败尝试只留最近 10 条摘要（无 action/parameters/result 原文）。"""
        ctx = self._context()
        failed = ctx["failed_paths"]
        self.assertEqual(len(failed), 10)
        self.assertEqual(ctx["failed_paths_total"], 27)
        for item in failed:
            self.assertNotIn("action", item, "命令原文应剥离")
            self.assertNotIn("parameters", item, "参数原文应剥离")
            self.assertNotIn("result", item, "输出原文应剥离")
            self.assertEqual(item["failure_type"], "environment")

    def test_context_size_bounded(self) -> None:
        """裁剪后状态体积应远小于原始 to_dict（回归：788KB → 70KB）。"""
        from main import _summary_mission_context

        mission = _ir_mission_with_bulk()
        raw_size = len(json.dumps(mission.to_dict(), ensure_ascii=False))
        ctx_size = len(json.dumps(_summary_mission_context(mission), ensure_ascii=False))
        self.assertLess(
            ctx_size, raw_size * 0.35,
            f"裁剪后仍占 {ctx_size / raw_size * 100:.0f}%（应 <35%）",
        )

    def test_events_removed(self) -> None:
        """原始事件流由 transcript 承载，状态里不再重复。"""
        ctx = self._context()
        self.assertNotIn("events", ctx)

    def test_small_mission_untouched(self) -> None:
        """小任务（证据/明细都少）不应被裁剪逻辑破坏。"""
        from main import _summary_mission_context

        mission = MissionState(
            target="10.0.0.1", goal="测试", authorized=True,
            mission_mode="ctf",
            target_spec={"kind": "network", "host": "10.0.0.1"},
        )
        mission.add_evidence("recon", "recon_report", "短报告", category="web")
        ctx = _summary_mission_context(mission)
        # 小任务没有 action_history/failed_paths，不应凭空出现
        self.assertNotIn("action_history_total", ctx)
        self.assertNotIn("failed_paths_total", ctx)
        # 证据仍被裁剪为元数据（统一行为，与大小无关）
        self.assertEqual(len(ctx["evidence_records"]), 1)
        self.assertNotIn("summary", ctx["evidence_records"][0])


class SummaryTranscriptTrimmingTest(unittest.TestCase):
    """`_build_summary_transcript` 的摘要化契约。"""

    def test_tool_result_summarized(self) -> None:
        """tool_result 只传摘要（工具名+rc+长度+片段），不传原文。"""
        from main import _build_summary_transcript

        payload = json.dumps({
            "agent": "Ethan",
            "tool_name": "scoped_shell",
            "output": (
                "<returncode>0</returncode>"
                "<stdout_tail>Welcome to Web_TR1\n"
                + "x" * 5000
                + "</stdout_tail>"
            ),
        })
        transcript = _build_summary_transcript([
            {"event_type": "tool_result", "agent_name": "Ethan",
             "content": payload},
        ])
        self.assertIn("scoped_shell", transcript)
        self.assertIn("rc=0", transcript)
        # 原文片段只保留 300 字符，不能出现全文
        self.assertLess(len(transcript), 500, f"摘要过长：{len(transcript)}")
        self.assertNotIn("x" * 1000, transcript, "工具输出原文必须剥离")

    def test_tool_call_args_stripped(self) -> None:
        """tool_call_end 只留工具名（完整命令参数剥离）。"""
        from main import _build_summary_transcript

        payload = json.dumps({
            "tool_call_id": "call_1",
            "tool_name": "scoped_shell",
            "full_args": '{"command": "nmap -Pn -sV 10.8.128.122"}',
        })
        transcript = _build_summary_transcript([
            {"event_type": "tool_call_end", "agent_name": "Ethan",
             "content": payload},
        ])
        self.assertIn("[工具调用] scoped_shell", transcript)
        self.assertNotIn("nmap -Pn", transcript, "命令参数必须剥离")

    def test_text_block_unwrapped(self) -> None:
        """text_end 只留正文（剥掉 block_id 等 JSON 包装）。"""
        from main import _build_summary_transcript

        payload = json.dumps({
            "block_id": "text:Ethan:2",
            "full_text": "我先做端口探测。",
        })
        transcript = _build_summary_transcript([
            {"event_type": "text_end", "agent_name": "Ethan",
             "content": payload},
        ])
        self.assertIn("我先做端口探测。", transcript)
        self.assertNotIn("block_id", transcript, "JSON 包装必须剥离")

    def test_control_events_skipped(self) -> None:
        """纯控制事件（agent_reply_started 等）对报告无信息量，跳过。"""
        from main import _build_summary_transcript

        transcript = _build_summary_transcript([
            {"event_type": "agent_reply_started", "content": '{"agent": "x"}'},
            {"event_type": "thinking_start", "content": '{"block_id": "y"}'},
            {"event_type": "text_start", "content": '{"block_id": "z"}'},
            {"event_type": "tool_call_start", "content": '{"tool_call_id": "w"}'},
            {"event_type": "target_info", "content": ""},
        ])
        self.assertEqual(transcript, "", "控制事件不应出现在 transcript 里")


if __name__ == "__main__":
    unittest.main()
