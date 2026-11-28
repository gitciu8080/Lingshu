"""时间线构建：跨文件可靠排序，路径锁在工作区。

Hunt 的报告格式要求时间线，此前只能让模型用 grep/sort 手搓——不同日志的
时间戳格式不同，跨文件排序不可靠。这里只做一件事：把多来源归一成一条流。
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from Tools import LogTimeline


class BuildTimelineTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "auth.log").write_text(
            "Nov 28 10:12:03 sshd[1]: Failed password for root\n"
            "Nov 28 10:12:09 sshd[1]: Accepted password for ops\n"
            "no timestamp here\n",
            encoding="utf-8",
        )
        (self.root / "app.log").write_text(
            "2026-11-28T10:12:05 app: 上传 shell.php\n"
            "2026-11-28 10:12:07 app: 执行命令\n",
            encoding="utf-8",
        )
        (self.root / "audit.log").write_text(
            "type=EXECVE msg=audit(1764300000.123:45): argc=2\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_merges_sources_in_time_order(self) -> None:
        result = LogTimeline.build_timeline(
            ["auth.log", "app.log"], root=self.root,
        )
        times = [event["time"] for event in result["events"]]
        self.assertEqual(times, sorted(times), "跨文件必须按时间排序")
        self.assertEqual({event["source"] for event in result["events"]},
                         {"auth.log", "app.log"})
        self.assertGreaterEqual(result["total"], 4)

    def test_pattern_filters_lines(self) -> None:
        result = LogTimeline.build_timeline(
            ["auth.log"], root=self.root, pattern="failed",
        )
        self.assertEqual(len(result["events"]), 1)
        self.assertIn("Failed password", result["events"][0]["text"])

    def test_since_until_window(self) -> None:
        result = LogTimeline.build_timeline(
            ["app.log"], root=self.root,
            since="2026-11-28 10:12:06", until="2026-11-28 10:12:08",
        )
        self.assertEqual(len(result["events"]), 1)
        self.assertIn("执行命令", result["events"][0]["text"])

    def test_auditd_epoch_timestamp(self) -> None:
        result = LogTimeline.build_timeline(["audit.log"], root=self.root)
        self.assertEqual(len(result["events"]), 1)
        self.assertEqual(result["events"][0]["source"], "audit.log")

    def test_directory_expands_and_limit_marks_truncation(self) -> None:
        result = LogTimeline.build_timeline(["."], root=self.root, limit=2)
        self.assertEqual(result["returned"], 2)
        self.assertTrue(result["truncated"])

    def test_path_escape_rejected(self) -> None:
        for bad in ("/etc/passwd", "../outside.log"):
            with self.assertRaises(LogTimeline.TimelineError, msg=bad):
                LogTimeline.build_timeline([bad], root=self.root)


if __name__ == "__main__":
    unittest.main()
