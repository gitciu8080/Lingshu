"""已实施 C2 聚合：只认 c2_actions，线索不参与。

作战台列表用于“再次控制”，所以这里钉三件事：
- 只有实际执行过的 listener/exec/kill_session 才成为目标；
- 状态按 msfrpcd 实时数据标注，拿不到实时状态时保守显示 unknown；
- generate 只是载荷产物，不形成控制目标。
"""
from __future__ import annotations

import unittest

from Tools.C2 import implemented_targets


def _mission(*actions) -> dict:
    return {"c2_actions": list(actions)}


def _status(*, jobs=(), sessions=(), available=True) -> dict:
    return {
        "available": available,
        "jobs": [{"id": jid, "name": "Exploit: multi/handler"} for jid in jobs],
        "sessions": [{"id": sid, "host": "10.0.0.5"} for sid in sessions],
    }


class ListenerAggregationTest(unittest.TestCase):
    def test_active_listener(self) -> None:
        mission = _mission({
            "action": "listener", "job_id": "0",
            "lhost": "127.0.0.1", "lport": 4444,
            "payload": "linux/x64/shell_reverse_tcp",
        })
        items = implemented_targets(mission, _status(jobs=["0"]))
        self.assertEqual(len(items), 1)
        item = items[0]
        self.assertEqual(item["kind"], "listener")
        self.assertEqual(item["target"], "127.0.0.1:4444")
        self.assertEqual(item["status"], "active")
        self.assertEqual(item["job_id"], "0")

    def test_stopped_listener_when_job_missing(self) -> None:
        mission = _mission({
            "action": "listener", "job_id": "0", "lhost": "127.0.0.1", "lport": 4444,
        })
        items = implemented_targets(mission, _status(jobs=[]))
        self.assertEqual(items[0]["status"], "stopped")

    def test_unknown_when_status_unavailable(self) -> None:
        mission = _mission({
            "action": "listener", "job_id": "0", "lhost": "127.0.0.1", "lport": 4444,
        })
        items = implemented_targets(mission, {"available": False, "error": "down"})
        self.assertEqual(items[0]["status"], "unknown")

    def test_stop_job_marks_stopped(self) -> None:
        mission = _mission(
            {"action": "listener", "job_id": "0", "lhost": "127.0.0.1", "lport": 4444},
            {"action": "stop_job", "job_id": "0"},
        )
        items = implemented_targets(mission, _status(jobs=["0"]))
        self.assertEqual(items[0]["status"], "stopped")
        self.assertEqual(items[0]["last_action"], "stop_job")

    def test_listener_target_falls_back_to_lhost_lport(self) -> None:
        mission = _mission({
            "action": "listener", "job_id": "1", "lhost": "127.0.0.1", "lport": 5555,
        })
        items = implemented_targets(mission, _status(jobs=["1"]))
        self.assertEqual(items[0]["target"], "127.0.0.1:5555")


class SessionAggregationTest(unittest.TestCase):
    def test_active_session_from_exec(self) -> None:
        mission = _mission({
            "action": "exec", "session_id": "3", "host": "10.0.0.5",
            "command": "id", "output_chars": 12,
        })
        items = implemented_targets(mission, _status(sessions=["3"]))
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["kind"], "session")
        self.assertEqual(items[0]["target"], "10.0.0.5")
        self.assertEqual(items[0]["status"], "active")
        self.assertEqual(items[0]["command"], "id")

    def test_closed_session_when_missing_from_live_list(self) -> None:
        mission = _mission({
            "action": "exec", "session_id": "3", "host": "10.0.0.5", "command": "id",
        })
        items = implemented_targets(mission, _status(sessions=[]))
        self.assertEqual(items[0]["status"], "closed")

    def test_kill_session_marks_killed(self) -> None:
        mission = _mission(
            {"action": "exec", "session_id": "3", "host": "10.0.0.5", "command": "id"},
            {"action": "kill_session", "session_id": "3", "host": "10.0.0.5"},
        )
        items = implemented_targets(mission, _status(sessions=["3"]))
        self.assertEqual(items[0]["status"], "killed")
        self.assertEqual(items[0]["last_action"], "kill_session")

    def test_generate_is_not_a_control_target(self) -> None:
        mission = _mission({
            "action": "generate", "path": "a.elf", "payload": "linux/x64/shell_reverse_tcp",
            "lhost": "127.0.0.1", "lport": 4444,
        })
        self.assertEqual(implemented_targets(mission, _status()), [])


class OrderingAndLimitsTest(unittest.TestCase):
    def test_active_items_come_first(self) -> None:
        mission = _mission(
            {"action": "exec", "session_id": "1", "host": "10.0.0.5", "command": "id"},
            {"action": "listener", "job_id": "0", "lhost": "127.0.0.1", "lport": 4444},
        )
        items = implemented_targets(mission, _status(jobs=["0"], sessions=[]))
        self.assertEqual([item["kind"] for item in items], ["listener", "session"])

    def test_limit(self) -> None:
        mission = _mission(*[
            {"action": "listener", "job_id": str(i),
             "lhost": "127.0.0.1", "lport": 4000 + i}
            for i in range(5)
        ])
        items = implemented_targets(mission, _status(jobs=[str(i) for i in range(5)]), limit=2)
        self.assertEqual(len(items), 2)


if __name__ == "__main__":
    unittest.main()
