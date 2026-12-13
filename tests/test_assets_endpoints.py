"""资产台账与端点层（合并自 4 个历史测试文件）。

本文件由分批测试整合生成：各组用例保持原样，仅合并 import 与顶层命名，
重名符号以 `<来源模块>__<原名>` 前缀区分。
"""
from __future__ import annotations

from Tools.ScopeRegistry import ScopeRegistry
from agent.Orchestrator import (
    _auto_expand_scope_for_asset,
    mlps_completion_gate,
)
from agent.Orchestrator import _register_endpoints
from agent.categorize import extract_assets, extract_verdicts
from agent.categorize import extract_endpoints
from core import asset_index as ai
from core import auth
from core.TaskState import AssetRecord, MissionState
from core.TaskState import MissionState, MissionStore
from pathlib import Path
from unittest import mock
from unittest.mock import patch
import asyncio
import httpx
import json
import tempfile
import unittest


# ── 来源: test_endpoints.py — 端点层（资产 → 端点）回归：抽取、去重合并、持久化。 ──
#    
#    资产台账只到 host:port，报告里的发现回连不到具体 URL——这一层补的就是
#    「哪台机器的哪个路径、什么方法、什么状态码」。抽错会污染台账，抽漏则测绘
#    视图仍然只能画主机图，所以两侧都钉住。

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


# ── 来源: test_endpoint_anchors.py — finding/attack_step → asset/endpoint 精确锚点：字段写入、旧任务兼容、端点登记返回值。 ──

def _mission() -> MissionState:
    mission = MissionState(target="10.0.0.5", goal="锚点测试", authorized=True)
    mission.target_spec = {"host": "10.0.0.5", "kind": "network"}
    return mission

class AttackStepAnchorTest(unittest.TestCase):
    def test_anchors_written_when_present(self) -> None:
        mission = _mission()
        mission.add_attack_step(
            "验证 /admin 弱口令", "报告正文", "Apache", "CVE-2024-0001",
            evidence_id="e1",
            endpoint_ids=["ep1", "ep2"], asset_ids=["as1"],
            attempt_id="a3", anchor_source="report_extract",
        )
        step = mission.attack_chain[-1]
        self.assertEqual(step["endpoint_ids"], ["ep1", "ep2"])
        self.assertEqual(step["asset_ids"], ["as1"])
        self.assertEqual(step["attempt_id"], "a3")
        self.assertEqual(step["anchor_source"], "report_extract")
        self.assertEqual(step["evidence_id"], "e1")

    def test_no_anchor_keys_when_absent(self) -> None:
        mission = _mission()
        mission.add_attack_step("普通步骤", "报告")
        step = mission.attack_chain[-1]
        for key in ("endpoint_ids", "asset_ids", "attempt_id", "anchor_source"):
            self.assertNotIn(key, step, msg=f"空锚点不应写键：{key}")

    def test_empty_lists_are_not_written(self) -> None:
        mission = _mission()
        mission.add_attack_step("步骤", "报告", endpoint_ids=[], asset_ids=[])
        step = mission.attack_chain[-1]
        self.assertNotIn("endpoint_ids", step)
        self.assertNotIn("asset_ids", step)

class FindingAnchorTest(unittest.TestCase):
    def test_finding_mirrors_anchors(self) -> None:
        mission = _mission()
        mission.add_finding(
            "Mike", "发现报告", evidence_id="e2",
            endpoint_ids=["ep9"], asset_ids=[], attempt_id="a1",
            anchor_source="report_extract",
        )
        entry = mission.findings[-1]
        self.assertEqual(entry["evidence_id"], "e2")
        self.assertEqual(entry["endpoint_ids"], ["ep9"])
        self.assertEqual(entry["attempt_id"], "a1")
        self.assertNotIn("asset_ids", entry)

class RegisterEndpointsReturnTest(unittest.TestCase):
    def test_returns_endpoint_records_with_stable_ids(self) -> None:
        mission = _mission()
        report = "观测到 GET /admin 返回 200，另有 POST /api/login 返回 401。"
        records = _register_endpoints(
            mission, report, source="recon", evidence_id="",
        )
        self.assertTrue(records, "应至少抽出一个端点")
        self.assertTrue(all(getattr(record, "id", "") for record in records))
        self.assertEqual(len(mission.endpoints), len(records))

        # 同一份报告再登记：合并到既有记录，id 稳定，不新增
        again = _register_endpoints(mission, report, source="recon", evidence_id="")
        self.assertEqual([record.id for record in again], [record.id for record in records])
        self.assertEqual(len(mission.endpoints), len(records))

class LegacyCompatibilityTest(unittest.TestCase):
    def test_old_mission_json_without_anchors_loads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "legacy.json"
            path.write_text(json.dumps({
                "target": "10.0.0.5", "goal": "旧任务", "authorized": True,
                "phase": "completed",
                "findings": [{"timestamp": "2026-01-01T00:00:00+08:00",
                              "source": "Recon", "report": "旧报告"}],
                "attack_chain": [{"timestamp": "2026-01-01T00:00:00+08:00",
                                  "objective": "旧步骤", "report": "旧正文"}],
            }, ensure_ascii=False), encoding="utf-8")
            mission = MissionStore(path).load()
            self.assertIsNotNone(mission)
            assert mission is not None
            self.assertNotIn("endpoint_ids", mission.attack_chain[0])
            self.assertEqual(mission.judge_decisions, [])

    def test_judge_decisions_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = MissionStore(Path(tmp) / "mission.json")
            mission = _mission()
            mission.judge_decisions = [
                {"decision": "deny", "rule": "persistence", "reason": "cron"},
            ]
            store.save(mission)
            loaded = store.load()
            assert loaded is not None
            self.assertEqual(loaded.judge_decisions[0]["rule"], "persistence")


# ── 来源: test_asset_index.py — 跨任务资产索引：写入去重、用户隔离、脱敏、回填幂等。 ──

def _test_asset_index__mission(**overrides):
    payload = {
        "target": "10.0.0.5",
        "assets": [
            {
                "id": "as1", "host": "10.0.0.5", "port": 22, "service": "ssh OpenSSH",
                "source": "recon", "evidence_ids": ["e1"], "confidence": 0.9,
                "first_seen": "2026-11-01T10:00:00+08:00",
                "last_seen": "2026-11-01T10:00:00+08:00",
            },
            {
                "id": "as2", "host": "10.0.0.5", "port": 8080, "service": "http Uvicorn",
                "source": "recon", "evidence_ids": [], "confidence": 0.7,
                "first_seen": "2026-11-01T10:00:00+08:00",
                "last_seen": "2026-11-01T10:00:00+08:00",
            },
        ],
        "endpoints": [
            {
                "id": "ep1", "host": "10.0.0.5", "port": 8080, "scheme": "http",
                "path": "/admin", "method": "GET", "status": 200, "title": "后台",
                "source": "recon", "evidence_ids": ["e1"],
                "first_seen": "2026-11-01T10:00:00+08:00",
                "last_seen": "2026-11-01T10:00:00+08:00",
            },
            {
                "id": "ep2", "host": "10.0.0.5", "port": 8080, "scheme": "http",
                "path": "/legacy.evil.example.com/x", "method": "GET",
                "status": None, "title": "", "source": "recon", "evidence_ids": [],
            },
        ],
        "attack_chain": [
            {
                "timestamp": "2026-11-01T10:05:00+08:00",
                "objective": "/admin 弱口令验证",
                "report": "验证通过",
                "service": "Apache 2.4.7",
                "cve": "",
                "evidence_id": "e2",
            },
        ],
        "evidence_records": [
            {"id": "e2", "kind": "attack_report", "verification": {"status": "verified"}},
        ],
    }
    payload.update(overrides)
    return payload

class AssetIndexTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._patch = patch.object(auth, "DB_PATH", Path(self._tmp.name) / "test.db")
        self._patch.start()
        ai.init_asset_index()

    def tearDown(self) -> None:
        self._patch.stop()
        self._tmp.cleanup()

    def test_index_and_prior_context(self) -> None:
        counts = ai.index_mission("sess-a", _test_asset_index__mission(), user_id=7)
        self.assertEqual(counts, {"assets": 2, "endpoints": 2, "findings": 1})

        context = ai.prior_context(7, "10.0.0.5")
        self.assertIn("10.0.0.5", context)              # 当前目标原样保留
        self.assertIn("22/ssh", context)
        self.assertIn("8080/http", context)
        self.assertIn("/admin", context)
        self.assertIn("已验证", context)                 # 历史漏洞验证状态
        self.assertLessEqual(len(context), ai._PRIOR_CONTEXT_MAX_CHARS)

    def test_user_isolation(self) -> None:
        ai.index_mission("sess-a", _test_asset_index__mission(), user_id=7)
        self.assertEqual(ai.prior_context(8, "10.0.0.5"), "")
        self.assertTrue(ai.prior_context(7, "10.0.0.5"))

    def test_other_domains_are_redacted(self) -> None:
        ai.index_mission("sess-a", _test_asset_index__mission(), user_id=7)
        context = ai.prior_context(7, "10.0.0.5")
        self.assertNotIn("evil.example.com", context)
        self.assertIn("[已脱敏域名]", context)

    def test_upsert_merges_and_keeps_first_seen(self) -> None:
        ai.index_mission("sess-a", _test_asset_index__mission(), user_id=7)
        again = _test_asset_index__mission()
        again["assets"][0]["last_seen"] = "2026-11-20T10:00:00+08:00"
        again["assets"][0]["service"] = "ssh OpenSSH 10.2"
        ai.index_mission("sess-b", again, user_id=7)

        stats = ai.index_stats(7)
        self.assertEqual(stats["assets"], 2)          # 同键合并，不新增

        conn = auth.get_db()
        try:
            row = conn.execute(
                "SELECT first_seen, last_seen, session_refs FROM asset_index "
                "WHERE user_id = 7 AND port = 22",
            ).fetchone()
        finally:
            conn.close()
        self.assertEqual(row["first_seen"], "2026-11-01T10:00:00+08:00")
        self.assertEqual(row["last_seen"], "2026-11-20T10:00:00+08:00")
        refs = json.loads(row["session_refs"])
        self.assertEqual(refs, ["sess-a", "sess-b"])

    def test_index_mission_tolerates_bad_payload(self) -> None:
        self.assertEqual(
            ai.index_mission("sess-x", None), {"assets": 0, "endpoints": 0, "findings": 0},
        )
        counts = ai.index_mission("sess-y", {"assets": [None, {"host": ""}]}, user_id=1)
        self.assertEqual(counts["assets"], 0)

    def test_backfill_skips_unchanged(self) -> None:
        sessions = Path(self._tmp.name) / "sessions"
        sessions.mkdir()
        (sessions / "sess-a.json").write_text(
            json.dumps(_test_asset_index__mission(), ensure_ascii=False), encoding="utf-8",
        )
        first = ai.backfill(sessions)
        self.assertEqual(first["files"], 1)
        self.assertEqual(first["indexed"], 1)

        second = ai.backfill(sessions)
        self.assertEqual(second["skipped"], 1)
        self.assertEqual(second["indexed"], 0)

        forced = ai.backfill(sessions, force=True)
        self.assertEqual(forced["indexed"], 1)


# ── 来源: test_asset_mapping_mlps.py — 资产台账 + scope 自动扩容 + AssetIntel + mlps 测试（纯本地）。 ──

def _test_asset_mapping_mlps__mission(**kw) -> MissionState:
    defaults = dict(target="192.168.1.1", goal="g", authorized=True,
                    session_id="asset-test", mission_mode="mlps")
    defaults.update(kw)
    return MissionState(**defaults)

class AssetLedgerTest(unittest.TestCase):
    def test_add_asset_dedup_and_update(self) -> None:
        mission = _test_asset_mapping_mlps__mission()
        evidence = mission.add_evidence("Recon", "recon_report", "r", confidence=0.9)
        first = mission.add_asset("192.168.1.10", 80, "http",
                                  source="Ethan", evidence_ids=[evidence.id],
                                  confidence=0.9)
        second = mission.add_asset("192.168.1.10", 80, "httpd",
                                   source="Ethan", evidence_ids=[evidence.id],
                                   confidence=0.7)
        self.assertIs(first, second)                 # 同 (host,port) 更新而非新增
        self.assertEqual(first.service, "httpd")     # service 被刷新
        self.assertEqual(first.confidence, 0.9)      # confidence 取 max
        self.assertEqual(len(mission.assets), 1)
        third = mission.add_asset("192.168.1.10", 443, "https",
                                  source="Ethan", evidence_ids=[evidence.id])
        self.assertEqual(len(mission.assets), 2)
        self.assertEqual([a.id for a in mission.assets], ["as1", "as2"])
        actions = [getattr(e, "action", None) for e in mission.events]
        self.assertIn("asset_added", actions)
        self.assertIn("asset_updated", actions)

    def test_empty_host_rejected(self) -> None:
        with self.assertRaises(ValueError):
            _test_asset_mapping_mlps__mission().add_asset("  ")

    def test_roundtrip_and_legacy_migration(self) -> None:
        from dataclasses import asdict
        mission = _test_asset_mapping_mlps__mission()
        evidence = mission.add_evidence("Recon", "recon_report", "r", confidence=0.9)
        mission.add_asset("10.0.0.5", 22, "ssh", source="Ethan",
                          evidence_ids=[evidence.id], confidence=0.9)
        data = mission.to_dict()
        self.assertIn("assets", data)
        restored = MissionState(**{**{k: v for k, v in data.items()
                                      if k not in ("phase", "assets")},
                                    "phase": mission.phase,
                                    "assets": [AssetRecord(**a) for a in data["assets"]]})
        self.assertEqual(restored.assets[0].host, "10.0.0.5")
        # 旧 v8 文件无 assets 键 → 默认 []（load 侧由 defaults 合并覆盖）
        legacy = asdict(mission)
        legacy.pop("assets")
        self.assertNotIn("assets", legacy)

class ExtractAssetsTest(unittest.TestCase):
    def test_nmap_httpx_table_and_hostname(self) -> None:
        report = """Nmap scan report for l1-portal (10.8.20.31)
PORT     STATE SERVICE
80/tcp   open  http
8443/tcp open  https   OpenSSL
Nmap scan report for 10.8.20.35
22/tcp open ssh
http://10.8.20.40:8080 [200] [登录页] [tomcat]
| 10.8.20.41 | 3306 | mysql | 弱口令 |
sso.corp.internal:9000 发现管理端"""
        rows = extract_assets(report)
        keys = {(r["host"], r["port"]) for r in rows}
        self.assertIn(("10.8.20.31", 80), keys)
        self.assertIn(("10.8.20.31", 8443), keys)
        self.assertIn(("10.8.20.35", 22), keys)
        self.assertIn(("10.8.20.40", 8080), keys)
        self.assertIn(("10.8.20.41", 3306), keys)
        self.assertIn(("sso.corp.internal", 9000), keys)

    def test_empty_and_limit(self) -> None:
        self.assertEqual(extract_assets(""), [])
        self.assertEqual(extract_assets(None), [])
        big = "\n".join(f"host{i}.top:80" for i in range(200))
        self.assertEqual(len(extract_assets(big, limit=20)), 20)

class ScopeAutoExpandTest(unittest.TestCase):
    def _registry(self) -> ScopeRegistry:
        registry = ScopeRegistry()
        registry.add_base_target("192.168.1.1")
        return registry

    def test_in_authorized_cidr_auto_registers(self) -> None:
        registry = self._registry()
        registry.add_network("192.168.1.0/24", evidence="任务书", approved_by="test")
        mission = _test_asset_mapping_mlps__mission(auto_scope_expand=False)   # 开关关，但网段内恒开
        # 网段内 IP 本就 is_ip_allowed=True —— 无需扩容，函数返回 False
        self.assertFalse(_auto_expand_scope_for_asset(
            mission, registry, "192.168.1.50"))
        self.assertTrue(registry.is_ip_allowed("192.168.1.50"))

    def test_out_of_scope_flag_off_not_expanded(self) -> None:
        registry = self._registry()
        mission = _test_asset_mapping_mlps__mission(auto_scope_expand=False)
        self.assertFalse(_auto_expand_scope_for_asset(
            mission, registry, "192.168.5.20"))
        self.assertFalse(registry.is_ip_allowed("192.168.5.20"))

    def test_flag_on_private_expands_with_audit(self) -> None:
        registry = self._registry()
        mission = _test_asset_mapping_mlps__mission(auto_scope_expand=True)
        self.assertTrue(_auto_expand_scope_for_asset(
            mission, registry, "192.168.5.20", evidence_note="e=e1"))
        self.assertTrue(registry.is_ip_allowed("192.168.5.20"))
        actions = [getattr(e, "action", None) for e in mission.events]
        self.assertIn("scope_auto_expanded", actions)

    def test_public_and_hostname_never_auto(self) -> None:
        registry = self._registry()
        mission = _test_asset_mapping_mlps__mission(auto_scope_expand=True)
        self.assertFalse(_auto_expand_scope_for_asset(
            mission, registry, "45.33.32.156"))          # 公网
        self.assertFalse(_auto_expand_scope_for_asset(
            mission, registry, "internal.corp.lan"))     # 主机名
        self.assertFalse(_auto_expand_scope_for_asset(
            mission, registry, "127.0.0.1"))             # 回环

    def test_ctf_mode_never_auto(self) -> None:
        registry = self._registry()
        mission = _test_asset_mapping_mlps__mission(auto_scope_expand=True, mission_mode="ctf")
        self.assertFalse(_auto_expand_scope_for_asset(
            mission, registry, "192.168.5.20"))

class IntelConfigTest(unittest.TestCase):
    def setUp(self) -> None:
        import core.intel_config as ic

        self.ic = ic
        self.tmp = Path(tempfile.mkdtemp(prefix="intel-cfg-"))
        self.patch = mock.patch.object(ic, "CONFIG_PATH", self.tmp / "intel.json")
        self.patch.start()

    def tearDown(self) -> None:
        self.patch.stop()

    def test_set_brief_get_delete(self) -> None:
        ic = self.ic
        ic.set_intel_key(13, "fofa", key="fofa_key_abcd1234", email="a@b.com")
        brief = ic.intel_keys_brief(13)
        dumped = json.dumps(brief)
        self.assertNotIn("fofa_key_abcd1234", dumped)   # 明文永不回前端
        self.assertTrue(brief["platforms"]["fofa"]["configured"])
        self.assertEqual(ic.get_intel_keys(13, "fofa")["key"], "fofa_key_abcd1234")
        # 用户池未配 → 平台池回退（本测未配平台池 → 空）
        self.assertEqual(ic.get_intel_keys(99, "fofa"), {})
        ic.delete_intel_key(13, "fofa")
        self.assertFalse(ic.intel_keys_brief(13)["platforms"]["fofa"]["configured"])

    def test_platform_pool_fallback(self) -> None:
        ic = self.ic
        ic.set_intel_key(None, "shodan", key="shodan_key_9988")
        # 用户 7 未配 → 回退平台池
        self.assertEqual(ic.get_intel_keys(7, "shodan")["key"], "shodan_key_9988")
        brief = ic.intel_keys_brief(7)
        self.assertEqual(brief["platforms"]["shodan"]["source"], "platform")

    def test_invalid_platform(self) -> None:
        with self.assertRaises(ValueError):
            self.ic.set_intel_key(13, "bogus", key="x")

class IntelEngineNormalizeTest(unittest.TestCase):
    """四引擎响应归一化（mock transport）。"""

    def test_fofa(self) -> None:
        from Tools.AssetIntel import intel_search

        payload = {"error": 0, "results": [
            ["http://1.2.3.4:8080", "1.2.3.4", 8080, "登录页", "nginx", "http"]]}
        async def handler(request: httpx.Request) -> httpx.Response:  # noqa: ANN001
            return httpx.Response(200, json=payload)
        async def call() -> list[dict]:
            async with httpx.AsyncClient(
                    transport=httpx.MockTransport(handler)) as client:
                with mock.patch("Tools.AssetIntel.get_intel_keys",
                                return_value={"key": "k", "email": "e"}):
                    _, rows, _ = await intel_search(client, 13, "fofa", "t", 10)
            return rows
        rows = asyncio_run_helper(call())
        self.assertEqual(rows[0]["ip"], "1.2.3.4")
        self.assertEqual(rows[0]["port"], 8080)
        self.assertEqual(rows[0]["source"], "fofa")

    def test_hunter(self) -> None:
        from Tools.AssetIntel import intel_search

        payload = {"code": 0, "data": {"arrange": [
            {"ip": "5.6.7.8", "port": 443, "domain": "a.com",
             "web_title": "后台", "component": "Tomcat", "protocol": "https"}]}}
        async def handler(request: httpx.Request) -> httpx.Response:  # noqa: ANN001
            return httpx.Response(200, json=payload)
        async def call() -> list[dict]:
            async with httpx.AsyncClient(
                    transport=httpx.MockTransport(handler)) as client:
                with mock.patch("Tools.AssetIntel.get_intel_keys",
                                return_value={"key": "k"}):
                    _, rows, _ = await intel_search(client, 13, "hunter", "t", 10)
            return rows
        rows = asyncio_run_helper(call())
        self.assertEqual(rows[0]["host"], "a.com")
        self.assertEqual(rows[0]["component"], "Tomcat")

def asyncio_run_helper(coro):
    import asyncio
    return asyncio.run(coro)

class MlpsModeTest(unittest.TestCase):
    def test_completion_gate(self) -> None:
        mission = _test_asset_mapping_mlps__mission()
        message = mlps_completion_gate(mission, success=True)
        self.assertIsNotNone(message)
        self.assertIn("测评单元判定", message)
        # 补足：10 条 verdict + 1 台资产
        evidence = mission.add_evidence("Attack", "attack_report", "r", confidence=0.8)
        for i in range(10):
            mission.add_fact(f"测评判定[单元{i}]: 符合", "Attack", [evidence.id],
                             category="verdict", confidence=0.85)
        mission.add_asset("10.0.0.5", 22, "ssh", source="Attack",
                          evidence_ids=[evidence.id])
        self.assertIsNone(mlps_completion_gate(mission, success=True))

    def test_failure_not_gated_non_mlps_not_gated(self) -> None:
        self.assertIsNone(mlps_completion_gate(_test_asset_mapping_mlps__mission(), success=False))
        m = _test_asset_mapping_mlps__mission(mission_mode="authorized_pentest")
        self.assertIsNone(mlps_completion_gate(m, success=True))

    def test_extract_verdicts(self) -> None:
        report = ("身份鉴别-a: 符合，口令策略已配置\n"
                  "**访问控制-b**: 部分符合 —— 存在共享账户\n"
                  "安全审计-c: 不符合，日志留存不足\n"
                  "这行没有判定词，不应命中。")
        rows = extract_verdicts(report)
        self.assertEqual([r["verdict"] for r in rows],
                         ["符合", "部分符合", "不符合"])
        self.assertTrue(all("测评判定[" in r["content"] for r in rows))

    def test_skill_mounted(self) -> None:
        from agent.Attack import _CYBERPENDA_SKILL_MAP, _ATTACK_CATALOG_CATEGORIES
        self.assertIn("mlps-assessment", _CYBERPENDA_SKILL_MAP["mlps"])
        self.assertIn("forensics", _ATTACK_CATALOG_CATEGORIES["mlps"])
        self.assertTrue(Path(
            "Skills/cyberpenda-bundles/mlps-assessment/SKILL.md").is_file())

    def test_report_template_exists(self) -> None:
        text = Path(
            "Skills/pentest-report-template/references/mlps-report-template.md"
        ).read_text(encoding="utf-8")
        for chapter in ("一、概述", "二、测试结论", "三、测试综述",
                        "四、测试结果", "五、安全等级与建议"):
            self.assertIn(chapter, text)

    def test_mission_mode_inference(self) -> None:
        from main import _mission_mode, _default_goal_for
        spec = _mission_mode.__globals__  # noqa: F841  (占位防误删)
        from Tools.target import normalize_target
        target_spec = normalize_target(tempfile.mkdtemp())
        self.assertEqual(_mission_mode(target_spec, "对系统开展等保三级测评，基线核查"),
                         "mlps")
        self.assertIn("等保", _default_goal_for("fast", "mlps"))
