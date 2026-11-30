"""工具输出内联：ToolResult 流累积、SSE 事件、持久化映射、文本产物预览。

背景：AgentScope 2.0.6 的 ToolCallEndEvent 不携带工具输出，真正的结果走
ToolResultStart/TextDelta/DataDelta/End 事件。此前 tooling 只消费到
ToolCallEnd，Web 控制台的“工具结果”永远为空，用户只能去任务产物里下载
stdout.txt。这里钉住新的捕获链路。
"""
from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path

from agentscope.event import (
    ToolCallDeltaEvent,
    ToolCallEndEvent,
    ToolCallStartEvent,
    ToolResultEndEvent,
    ToolResultStartEvent,
    ToolResultTextDeltaEvent,
)
from agentscope.message import Msg, TextBlock, ToolResultState

from Tools.tooling import ToolResultAccumulator, stream_agent_reply
from core.api_workspace import read_artifact_text
from core.session_events import PERSIST_EVENT_TYPES, message_operation
from core.workspace_service import WorkspaceService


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


if __name__ == "__main__":
    unittest.main()
