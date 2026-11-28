"""端点层（资产 → 端点）回归：抽取、去重合并、持久化。

资产台账只到 host:port，报告里的发现回连不到具体 URL——这一层补的就是
「哪台机器的哪个路径、什么方法、什么状态码」。抽错会污染台账，抽漏则测绘
视图仍然只能画主机图，所以两侧都钉住。
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from agent.categorize import extract_endpoints
from core.TaskState import MissionState, MissionStore


class ExtractEndpointsTest(unittest.TestCase):
    def test_absolute_url_with_status_title_and_params(self) -> None:
        found = extract_endpoints([
            "http://10.0.0.5:8080/admin?id=1&lang=zh [200] [后台登录] [nginx]",
        ])
        self.assertEqual(len(found), 1)
        endpoint = found[0]
        self.assertEqual(endpoint["host"], "10.0.0.5")
        self.assertEqual(endpoint["port"], 8080)
        self.assertEqual(endpoint["path"], "/admin?id=1&lang=zh")
        self.assertEqual(endpoint["status"], 200)
        self.assertEqual(endpoint["title"], "后台登录")
        self.assertEqual(endpoint["params"], ["id", "lang"])

    def test_method_and_relative_path_uses_default_host(self) -> None:
        found = extract_endpoints(
            ["POST /api/v1/login HTTP/1.1"],
            default_host="api.example.com",
        )
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["method"], "POST")
        self.assertEqual(found[0]["path"], "/api/v1/login")
        self.assertEqual(found[0]["host"], "api.example.com")

    def test_attachment_name_is_not_used_as_host(self) -> None:
        found = extract_endpoints(["GET /index.php"], default_host="challenge.zip")
        self.assertEqual(found, [], "非主机形态的默认目标不能当 host")

    def test_duplicate_endpoints_are_collapsed(self) -> None:
        found = extract_endpoints([
            "https://target.example.com/login [200] [登录]",
            "https://target.example.com/login [200] [登录]",
        ])
        self.assertEqual(len(found), 1)

    def test_multiple_paths_are_kept_separate(self) -> None:
        found = extract_endpoints([
            "GET https://target.example.com/a",
            "GET https://target.example.com/b",
        ])
        self.assertEqual({item["path"] for item in found}, {"/a", "/b"})


class EndpointLedgerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.mission = MissionState(target="10.0.0.5", goal="测绘", authorized=True)

    def test_same_endpoint_merges_and_keeps_one_row(self) -> None:
        first = self.mission.add_endpoint("10.0.0.5", port=8080, path="/admin")
        second = self.mission.add_endpoint(
            "10.0.0.5", port=8080, path="/admin",
            status=403, title="禁止访问", params=["id"],
        )
        self.assertIs(first, second)
        self.assertEqual(len(self.mission.endpoints), 1)
        self.assertEqual(second.status, 403)
        self.assertEqual(second.title, "禁止访问")
        self.assertEqual(second.params, ["id"])

    def test_different_method_is_a_distinct_endpoint(self) -> None:
        self.mission.add_endpoint("10.0.0.5", port=80, path="/api", method="GET")
        self.mission.add_endpoint("10.0.0.5", port=80, path="/api", method="POST")
        self.assertEqual(len(self.mission.endpoints), 2)

    def test_evidence_refs_are_validated_and_merged(self) -> None:
        evidence = self.mission.add_evidence("recon", "recon_report", "端点证据")
        endpoint = self.mission.add_endpoint(
            "10.0.0.5", path="/a", evidence_ids=[evidence.id, "e999"],
        )
        self.assertEqual(endpoint.evidence_ids, [evidence.id])
        self.mission.add_endpoint("10.0.0.5", path="/a", evidence_ids=[evidence.id])
        self.assertEqual(endpoint.evidence_ids, [evidence.id])

    def test_ledger_writes_audit_events(self) -> None:
        self.mission.add_endpoint("10.0.0.5", path="/a")
        self.mission.add_endpoint("10.0.0.5", path="/a", status=500)
        actions = [event.action for event in self.mission.events]
        self.assertIn("endpoint_added", actions)
        self.assertIn("endpoint_updated", actions)

    def test_path_without_leading_slash_is_normalized(self) -> None:
        endpoint = self.mission.add_endpoint("10.0.0.5", path="admin")
        self.assertEqual(endpoint.path, "/admin")


class EndpointPersistenceTest(unittest.TestCase):
    def test_endpoints_survive_save_and_load(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = MissionStore(Path(tmp) / "mission.json")
            mission = MissionState(target="10.0.0.5", goal="测绘", authorized=True)
            mission.add_endpoint("10.0.0.5", port=8080, path="/admin", status=200, title="后台")
            store.save(mission)

            restored = store.load()
            self.assertIsNotNone(restored)
            self.assertEqual(len(restored.endpoints), 1)
            endpoint = restored.endpoints[0]
            self.assertEqual(endpoint.path, "/admin")
            self.assertEqual(endpoint.status, 200)
            self.assertEqual(endpoint.title, "后台")


class EndpointEventTest(unittest.TestCase):
    """端点变更事件：测绘视图靠它替代 20s 轮询。"""

    def setUp(self) -> None:
        self.mission = MissionState(target="10.0.0.5", goal="测绘", authorized=True)

    def test_callback_fires_on_add_and_meaningful_update_only(self) -> None:
        seen: list[dict] = []
        self.mission.bind_endpoint_callback(seen.append)

        self.mission.add_endpoint("10.0.0.5", path="/a")
        self.mission.add_endpoint("10.0.0.5", path="/a")  # 只刷新 last_seen
        self.mission.add_endpoint("10.0.0.5", path="/a", status=500)

        self.assertEqual(len(seen), 2, "纯重复观测不应触发刷新")
        self.assertEqual(seen[0]["path"], "/a")
        self.assertEqual(seen[1]["status"], 500)
        self.assertEqual(seen[1]["endpoint_count"], 1)

    def test_callback_failure_does_not_block_ledger(self) -> None:
        def boom(payload):
            raise RuntimeError("事件出口故障")

        self.mission.bind_endpoint_callback(boom)
        endpoint = self.mission.add_endpoint("10.0.0.5", path="/b")
        self.assertEqual(len(self.mission.endpoints), 1)
        self.assertEqual(endpoint.path, "/b")


class ObserverLedgerTest(unittest.TestCase):
    """观测对象：合并语义与持久化（重启后处置引用与 UI 都依赖它）。"""

    def setUp(self) -> None:
        self.mission = MissionState(target="evidence.E01", goal="应急研判", authorized=True)

    def test_observer_merges_and_keeps_first_seen(self) -> None:
        first = self.mission.add_observer(
            "203.0.113.9", evidence="IOC 抽取 1", source="Attack",
        )
        first_seen = first.first_seen
        second = self.mission.add_observer(
            "203.0.113.9", evidence="IOC 抽取 2", source="Hunt",
        )
        self.assertIs(first, second)
        self.assertEqual(len(self.mission.observers), 1)
        self.assertEqual(second.first_seen, first_seen, "首末次时间必须分开")
        self.assertEqual(second.evidence, "IOC 抽取 2")
        self.assertEqual(second.source, "Hunt")

    def test_observer_survives_save_and_load(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = MissionStore(Path(tmp) / "mission.json")
            mission = MissionState(target="evidence.E01", goal="应急研判", authorized=True)
            mission.add_observer(
                "203.0.113.9", evidence="外联 C2", source="Orchestrator",
            )
            store.save(mission)

            restored = store.load()
            self.assertIsNotNone(restored)
            self.assertEqual(len(restored.observers), 1)
            record = restored.observers[0]
            self.assertEqual(record.ip, "203.0.113.9")
            self.assertEqual(record.evidence, "外联 C2")
            self.assertTrue(record.first_seen)


if __name__ == "__main__":
    unittest.main()
