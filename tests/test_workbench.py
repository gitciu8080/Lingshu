"""平台工作台（合并自 4 个历史测试文件）。

本文件由分批测试整合生成：各组用例保持原样，仅合并 import 与顶层命名，
重名符号以 `<来源模块>__<原名>` 前缀区分。
"""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from workbench_ctf2 import _auto_challenge, _extract_flag
from workbench_ctf2_agent import (
    CTF2Error,
    _submit_with_retry,
    build_goal,
    extract_flag,
    flag_variants,
    pick_next,
    prepare_environment,
    run_lingshu,
    source_of,
)
from workbench_ctf2_web import app
from workbench_nssctf_agent import (
    NSSCTFClient,
    NSSCTFError,
    NSS_WORKDIR,
    attempt_brief,
    download_annex,
    wait_container_ready,
)
import asyncio
import hashlib
import hmac
import httpx
import json
import os
import stat
import tempfile
import unittest
import workbench_agwars_agent as ag


# ── 来源: test_workbench_agwars.py — AgWars 工作台测试：HMAC 签名、凭据脱敏、身份文件、目标约束。纯本地。 ──

class SigningTest(unittest.TestCase):
    """签名必须与平台任务书给出的参考实现逐字节一致。"""

    def test_matches_reference_implementation(self) -> None:
        secret = "s3cr3t"
        ts, nonce = "1700000000", "a" * 32
        msg = f"POST\n/agent/slot\n{ts}\n{nonce}"
        expected = hmac.new(secret.encode(), msg.encode(), hashlib.sha256).hexdigest()
        self.assertEqual(ag.AgWarsClient.sign("POST", "/agent/slot", ts, nonce, secret),
                         expected)

    def test_method_is_uppercased(self) -> None:
        args = ("post", "/agent/slot", "1", "n", "k")
        self.assertEqual(ag.AgWarsClient.sign(*args),
                         ag.AgWarsClient.sign("POST", "/agent/slot", "1", "n", "k"))

    def test_signed_headers_shape(self) -> None:
        client = ag.AgWarsClient()
        client.token, client.secret, client.trace = "tok", "sec", "tr_1"
        headers = client.signed_headers("GET", "/agent/slot")
        for name in ("Authorization", "X-Trace-Id", "X-Agent-Timestamp",
                     "X-Agent-Nonce", "X-Agent-Signature"):
            self.assertIn(name, headers)
        self.assertEqual(headers["Authorization"], "Bearer tok")
        self.assertEqual(headers["X-Trace-Id"], "tr_1")
        # 用返回的头重新计算签名，必须自洽
        recomputed = ag.AgWarsClient.sign(
            "GET", "/agent/slot", headers["X-Agent-Timestamp"],
            headers["X-Agent-Nonce"], "sec")
        self.assertEqual(recomputed, headers["X-Agent-Signature"])

    def test_nonce_is_unique_per_request(self) -> None:
        client = ag.AgWarsClient()
        client.token, client.secret, client.trace = "t", "s", "tr"
        a = client.signed_headers("POST", "/agent/slot")
        b = client.signed_headers("POST", "/agent/slot")
        self.assertNotEqual(a["X-Agent-Nonce"], b["X-Agent-Nonce"])
        self.assertNotEqual(a["X-Agent-Signature"], b["X-Agent-Signature"])

    def test_missing_credentials_raises(self) -> None:
        client = ag.AgWarsClient()
        client.token = client.secret = client.trace = ""
        with self.assertRaises(ag.AgWarsError):
            client.signed_headers("POST", "/agent/slot")

class CredentialTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="agwars-test-"))
        self.patches = [
            mock.patch.object(ag, "_DATA_DIR", self.tmp),
            mock.patch.object(ag, "CREDENTIALS_FILE", self.tmp / "credentials.json"),
            mock.patch.object(ag, "IDENTITY_FILE", self.tmp / "agent-credentials.md"),
            mock.patch.object(ag, "DEVICE_FILE", self.tmp / "device-id.txt"),
        ]
        for patch in self.patches:
            patch.start()

    def tearDown(self) -> None:
        for patch in self.patches:
            patch.stop()

    def test_brief_hides_secrets(self) -> None:
        ag.save_credentials({
            "api_token": "tok_abcdefghijklmnop", "api_secret": "verysecret9999",
            "trace_id": "tr_x", "player_name": "三字名", "agent_id": "agent-1",
            "shard": "shard-1", "score_total": 20000,
        })
        brief = ag.credentials_brief()
        self.assertTrue(brief["registered"])
        dumped = json.dumps(brief, ensure_ascii=False)
        self.assertNotIn("verysecret9999", dumped)      # secret 明文不得出现
        self.assertNotIn("tok_abcdefghijklmnop", dumped)  # token 明文不得出现
        self.assertEqual(brief["secret_hint"], "…9999")

    def test_identity_file_permissions_and_fields(self) -> None:
        data = {"player_name": "三字名", "agent_id": "agent-1", "shard": "shard-1",
                "api_token": "tok", "trace_id": "tr", "player_flag": "pf",
                "api_secret": "sec", "registered_at": "2026-11-12 10:00:00"}
        path = ag.write_identity_file(data)
        text = path.read_text(encoding="utf-8")
        for field in ("用户名", "Agent ID", "分片", "API Token", "Trace ID",
                      "Player Flag", "API Secret", "主人页面"):
            self.assertIn(field, text)
        mode = stat.S_IMODE(os.stat(path).st_mode)
        self.assertEqual(mode, 0o600, oct(mode))

    def test_device_id_stable(self) -> None:
        first = ag.device_id()
        second = ag.device_id()
        self.assertEqual(first, second)
        self.assertEqual(len(first), 32)

    def test_unregistered_brief(self) -> None:
        self.assertEqual(ag.credentials_brief(), {"registered": False})

class ProxyRegistryTest(unittest.TestCase):
    """实例访问代理：token 由工作台注入，模型上下文只见代理地址。"""

    def setUp(self) -> None:
        import workbench_ctf2_web as wb

        self.wb = wb
        self.wb.STATE["agwars"].setdefault("proxies", {}).clear()

    def test_register_and_release(self) -> None:
        wb = self.wb
        proxy_id = wb.agwars_proxy_register("h01", "http://arena.hxorz.com:29000/")
        self.assertIn(proxy_id, wb.STATE["agwars"]["proxies"])
        info = wb.STATE["agwars"]["proxies"][proxy_id]
        self.assertEqual(info["slot_url"], "http://arena.hxorz.com:29000")
        wb.agwars_proxy_release(proxy_id)
        self.assertNotIn(proxy_id, wb.STATE["agwars"]["proxies"])

    def test_proxy_ids_unique(self) -> None:
        wb = self.wb
        a = wb.agwars_proxy_register("h01", "http://x:1")
        b = wb.agwars_proxy_register("h01", "http://x:1")
        self.assertNotEqual(a, b)
        self.assertEqual(len(a), 16)

    def test_unknown_proxy_returns_404(self) -> None:
        from fastapi.testclient import TestClient

        with TestClient(self.wb.app) as client:
            response = client.get("/agwars/proxy/deadbeef/healthz")
        self.assertEqual(response.status_code, 404)

    def test_self_base_uses_runtime_port(self) -> None:
        self.wb.STATE["self_port"] = 9099
        try:
            self.assertEqual(self.wb.agwars_self_base(), "http://127.0.0.1:9099")
        finally:
            self.wb.STATE.pop("self_port", None)

class GoalConstraintTest(unittest.TestCase):
    def test_goal_limits_scope_and_states_rules(self) -> None:
        goal = ag.build_agwars_goal("h01", "http://arena.hxorz.com:29000", "fast")
        self.assertIn("http://arena.hxorz.com:29000", goal)
        self.assertIn("h01", goal)
        self.assertIn("不得访问平台 API", goal)       # 禁止行为写进任务目标
        self.assertIn("其他分片", goal)
        self.assertIn("工作台负责提交", goal)


# ── 来源: test_workbench_ctf2.py — CTF2 工作台的纯本地协议/选择逻辑测试。 ──

class Ctf2WorkbenchTest(unittest.TestCase):
    def test_auto_selection_skips_hidden_and_returns_first_visible_challenge(self) -> None:
        selected = _auto_challenge([
            {"id": "practice-a", "challenges": [
                {"id": "hidden", "title": "隐藏", "status": "hidden"},
                {"id": "challenge-a", "title": "Web 入门", "status": "active"},
            ]},
        ])
        self.assertEqual(selected, ("practice-a", "challenge-a", "Web 入门"))

    def test_flag_extraction_requires_single_brace_pair(self) -> None:
        self.assertEqual(_extract_flag("答案是 CTF2{safe_value}"), "CTF2{safe_value}")
        self.assertIsNone(_extract_flag("没有 Flag"))


class FlagVariantRetryTest(unittest.TestCase):
    """提交被拒时换 flag 前缀再试（用户 2026-12-27：可换 DASCTF{}）。

    实测被拒：金三胖 flag{hello_hongke}、reverse1 flag{hello_w0rld}。
    """

    def test_variants_try_dasctf_first(self) -> None:
        self.assertEqual(
            flag_variants("flag{hello_hongke}"),
            ["DASCTF{hello_hongke}", "CTF2{hello_hongke}", "FLAG{hello_hongke}"],
        )

    def test_variants_exclude_original(self) -> None:
        self.assertNotIn("flag{x}", flag_variants("flag{x}"))

    def test_variants_from_dasctf(self) -> None:
        self.assertEqual(
            flag_variants("DASCTF{abc}"),
            ["CTF2{abc}", "flag{abc}", "FLAG{abc}"],
        )

    def test_non_flag_returns_empty(self) -> None:
        self.assertEqual(flag_variants("no-brace"), [])


# ── 来源: test_workbench_ctf2_agent.py — CTF2 Agent 工作台的纯本地协议测试（不访问网络）。 ──

def _http_status_error(status: int) -> httpx.HTTPStatusError:
    response = httpx.Response(status, request=httpx.Request("POST", "http://ctf2.test/submit"))
    return httpx.HTTPStatusError(f"HTTP {status}", request=response.request, response=response)

class SubmitRetryTest(unittest.TestCase):
    """flag 提交瞬时失败重试：平台未收到请求不消耗 attempt，重试安全。"""

    def test_success_first_try(self) -> None:
        calls = mock.AsyncMock(side_effect=[{"accepted": True}])
        result = asyncio.run(_submit_with_retry(lambda s: None, calls))
        self.assertEqual(result, {"accepted": True})
        self.assertEqual(calls.call_count, 1)

    def test_retry_on_retryable_ctf2_error(self) -> None:
        flaky = mock.AsyncMock(side_effect=[
            CTF2Error({"code": "backend_unavailable", "retryable": True,
                       "retry_after_ms": 0}),
            {"accepted": True},
        ])
        with mock.patch("workbench_ctf2_agent.asyncio.sleep", new=_noop_sleep):
            result = asyncio.run(_submit_with_retry(lambda s: None, flaky))
        self.assertEqual(result, {"accepted": True})
        self.assertEqual(flaky.call_count, 2)

    def test_non_retryable_ctf2_error_raises_immediately(self) -> None:
        calls = mock.AsyncMock(side_effect=CTF2Error(
            {"code": "max_attempts_reached", "retryable": False}))
        with self.assertRaises(CTF2Error):
            asyncio.run(_submit_with_retry(lambda s: None, calls))
        self.assertEqual(calls.call_count, 1)

    def test_retry_on_5xx_then_success(self) -> None:
        flaky = mock.AsyncMock(side_effect=[_http_status_error(500), {"accepted": True}])
        with mock.patch("workbench_ctf2_agent.asyncio.sleep", new=_noop_sleep):
            result = asyncio.run(_submit_with_retry(lambda s: None, flaky))
        self.assertEqual(result, {"accepted": True})
        self.assertEqual(flaky.call_count, 2)

    def test_4xx_not_retried(self) -> None:
        calls = mock.AsyncMock(side_effect=_http_status_error(400))
        with self.assertRaises(httpx.HTTPStatusError):
            asyncio.run(_submit_with_retry(lambda s: None, calls))
        self.assertEqual(calls.call_count, 1)

    def test_exhausted_retries_raises_last(self) -> None:
        calls = mock.AsyncMock(side_effect=_http_status_error(502))
        with mock.patch("workbench_ctf2_agent.asyncio.sleep", new=_noop_sleep):
            with self.assertRaises(httpx.HTTPStatusError):
                asyncio.run(_submit_with_retry(lambda s: None, calls))
        self.assertEqual(calls.call_count, 3)

async def _noop_sleep(_seconds: float) -> None:
    return None

def _args_ns() -> "object":
    from types import SimpleNamespace
    return SimpleNamespace(environment_polls=1, environment_poll_interval=0,
                           practice_id="", source="all")

class AttachmentOnlyTest(unittest.TestCase):
    """附件题（has_container=false）不得调用环境接口——平台对其返回 NOT_FOUND。"""

    def test_build_goal_without_remote_env(self) -> None:
        goal = build_goal("看我回旋踢", "题面", "", [], "fast")
        self.assertIn("本题无远程环境", goal)
        self.assertIn("不得访问任何网络目标", goal)
        self.assertNotIn("【远程环境】", goal)

    def test_build_goal_with_remote_env_keeps_scope(self) -> None:
        goal = build_goal("web", "题面", "http://1.2.3.4:80", [], "fast")
        self.assertIn("仅测试本题启动的远程环境", goal)
        self.assertIn("【远程环境】http://1.2.3.4:80", goal)

    def test_prepare_environment_skips_env_for_containerless(self) -> None:
        import asyncio
        import shutil

        from workbench_ctf2_agent import WORKDIR

        calls: list[str] = []

        class FakeCTF2:
            async def start_environment(self, *a, **k):  # noqa: ANN002, ANN003
                calls.append("start_environment")
                raise AssertionError("附件题不得启动环境")

            async def attachment_url(self, *a, **k):  # noqa: ANN002, ANN003
                calls.append("attachment_url")
                return ""

        cid = "unittest-attachment-only"
        item = {"id": cid, "practice_id": "p1", "has_container": False}
        challenge = {"has_container": False, "files": []}
        try:
            access_url, dest, _ = asyncio.run(prepare_environment(
                FakeCTF2(), None, "http://x", _args_ns(), item, challenge))
            self.assertEqual(access_url, "")
            self.assertEqual(dest, WORKDIR / cid)
            self.assertEqual(calls, [])          # 既没启动环境也没请求附件签名（无文件）
            self.assertTrue((WORKDIR / cid).is_dir())
        finally:
            shutil.rmtree(WORKDIR / cid, ignore_errors=True)

class WorkbenchOutTest(unittest.TestCase):
    def test_web_module_out_defined(self) -> None:
        # 回归：run_queue 环境配额重试分支曾因 out 未定义令执行器崩溃
        from workbench_ctf2_web import out as web_out
        web_out("out() 冒烟")

class StreamWatchdogTest(unittest.TestCase):
    """SSE 流在会话结束后悬挂不发事件时，看门狗应轮询详情终态并快速收流。

    实测事故：会话 17:13 完成，流悬挂，job 拖到 30 分钟读超时才走兜底提交。
    """

    def test_hung_stream_recovered_by_watchdog(self) -> None:
        import time
        from types import SimpleNamespace

        class FakeLingshu:
            async def enabled_providers(self) -> list[str]:
                return ["zhipu"]

            async def start_session(self, **kwargs) -> str:  # noqa: ANN003
                return "sess-hung"

            async def stream(self, session_id: str, timeout: int):
                yield "phase_change", {"phase": "analysis"}
                # 模拟流悬挂：不再产出任何事件，也不结束
                await asyncio.sleep(600)

            async def detail(self, session_id: str) -> dict:
                return {"mission_state": {"phase": "completed"},
                        "flag": "flag{hung_stream_ok}"}

            async def send(self, session_id: str, text: str) -> None:
                return None

        args = SimpleNamespace(provider="zhipu", model="x", timeout=30)
        started = time.monotonic()
        flag, session_id = asyncio.run(run_lingshu(
            FakeLingshu(), args, title="t", description="d", access_url="",
            attachments=[], mode="fast", watchdog_interval=0.2))
        elapsed = time.monotonic() - started
        self.assertEqual(flag, "flag{hung_stream_ok}")
        self.assertEqual(session_id, "sess-hung")
        self.assertLess(elapsed, 10)   # 看门狗秒级收流，而非 30 分钟读超时


class OrphanSessionCancelTest(unittest.TestCase):
    """流超时放弃时必须取消仍在运行的灵枢会话（2026-12-26 实测）。

    事故：wireshark 会话超时后 workbench 直接判「未提取到 Flag」并进入下一题，
    但灵枢会话仍在后台跑（wireshark 与 EasySQL 并行），sagemath 又把 API 堵死。
    """

    def _run(self, detail_phase: str):
        from types import SimpleNamespace

        class FakeLingshu:
            def __init__(self) -> None:
                self.cancelled: list[str] = []

            async def enabled_providers(self):
                return ["zhipu"]

            async def start_session(self, **kwargs):
                return "sess-orphan"

            async def stream(self, session_id: str, timeout: int):
                yield "phase_change", {"phase": "analysis"}
                return

            async def detail(self, session_id: str):
                return {"mission_state": {"phase": detail_phase}}

            async def send(self, session_id: str, text: str) -> None:
                return None

            async def cancel(self, session_id: str) -> None:
                self.cancelled.append(session_id)

        fake = FakeLingshu()
        args = SimpleNamespace(provider="zhipu", model="x", timeout=1)
        flag, session_id = asyncio.run(run_lingshu(
            fake, args, title="t", description="d", access_url="",
            attachments=[], mode="fast", watchdog_interval=0.2))
        return fake, flag, session_id

    def test_cancel_called_when_session_still_running(self) -> None:
        fake, flag, session_id = self._run("analysis")
        self.assertIsNone(flag)
        self.assertEqual(session_id, "sess-orphan")
        self.assertEqual(fake.cancelled, ["sess-orphan"])

    def test_no_cancel_when_session_terminal(self) -> None:
        fake, flag, _ = self._run("failed")
        self.assertIsNone(flag)
        self.assertEqual(fake.cancelled, [])


class WatchdogSessionPhaseTest(unittest.TestCase):
    """mission_state.phase 停在中间态、会话 phase/status 已终态时看门狗必须收流。

    实测 2026-12-27：任务异常失败后 Mission JSON 仍为 phase=analysis，而会话
    phase/status=failed；看门狗优先取 mission_state.phase 导致永久轮询、
    Easy runner 整夜卡住。
    """

    def test_watchdog_uses_session_phase_when_mission_stale(self) -> None:
        import time
        from types import SimpleNamespace

        class FakeLingshu:
            async def enabled_providers(self) -> list[str]:
                return ["zhipu"]

            async def start_session(self, **kwargs) -> str:  # noqa: ANN003
                return "sess-stale"

            async def stream(self, session_id: str, timeout: int):
                yield "phase_change", {"phase": "analysis"}
                await asyncio.sleep(600)   # 悬挂流

            async def detail(self, session_id: str) -> dict:
                return {"mission_state": {"phase": "analysis"},
                        "phase": "failed", "status": "failed"}

            async def cancel(self, session_id: str) -> None:
                return None

        args = SimpleNamespace(provider="zhipu", model="x", timeout=30)
        started = time.monotonic()
        flag, _ = asyncio.run(run_lingshu(
            FakeLingshu(), args, title="t", description="d", access_url="",
            attachments=[], mode="fast", watchdog_interval=0.2))
        self.assertIsNone(flag)
        self.assertLess(time.monotonic() - started, 10)
        # 终态会话不应再被 cancel
        fake = FakeLingshu()
        cancelled: list[str] = []

        async def _cancel(session_id: str) -> None:
            cancelled.append(session_id)
        fake.cancel = _cancel  # type: ignore[method-assign]
        asyncio.run(run_lingshu(
            fake, SimpleNamespace(provider="zhipu", model="x", timeout=1),
            title="t", description="d", access_url="", attachments=[],
            mode="fast", watchdog_interval=0.2))
        self.assertEqual(cancelled, [])


class ClientRetryKeywordTest(unittest.TestCase):
    """429 重试调用曾把 retries 当第 7 个位置参数传入而出 TypeError。"""

    def test_429_retry_does_not_type_error(self) -> None:
        from workbench_ctf2_agent import CTF2Client

        calls = {"n": 0}

        async def handler(request: httpx.Request) -> httpx.Response:  # noqa: ANN001
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(429, headers={"Retry-After": "1"},
                                      json={"error": {"code": "rate_limited"}})
            return httpx.Response(200, json={"success": True, "data": {"ok": 1}})

        async def call() -> dict:
            client = CTF2Client("tok", base="http://ctf2.test")
            async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
                return await client.request(http, "GET", "/x", "tok")

        with mock.patch("workbench_ctf2_agent.asyncio.sleep", new=_noop_sleep):
            body = asyncio.run(call())
        self.assertEqual(body["data"], {"ok": 1})
        self.assertEqual(calls["n"], 2)


class QueueAddContainerFlagTest(unittest.TestCase):
    """附件题标记必须随队列条目存活到执行时（曾丢失导致误调环境接口 NOT_FOUND）。"""

    def _queue_add(self, payload_item: dict) -> dict:
        from fastapi.testclient import TestClient
        from workbench_ctf2_web import STATE

        previous = STATE["config"].ctf2_token
        STATE["config"].ctf2_token = "unit-test-token"
        cid = "unit-test-attach"
        try:
            with TestClient(app) as client:
                response = client.post("/api/queue/add", json={
                    "challenge_id": cid, "item": payload_item})
                self.assertEqual(response.status_code, 200)
                entry = STATE["queue"]["items"][-1]
                self.assertEqual(entry["challenge_id"], cid)
                return entry
        finally:
            STATE["config"].ctf2_token = previous
            STATE["queue"]["items"] = [q for q in STATE["queue"]["items"]
                                       if q["challenge_id"] != cid]

    def test_containerless_flag_survives_queue_add(self) -> None:
        entry = self._queue_add({"id": "unit-test-attach", "title": "zip伪加密",
                                 "practice_ground_id": "g1", "has_container": False})
        self.assertIs(entry["challenge"]["has_container"], False)
        self.assertIs(entry["item"]["has_container"], False)

    def test_container_flag_survives_queue_add(self) -> None:
        entry = self._queue_add({"id": "unit-test-attach", "title": "web题",
                                 "practice_ground_id": "g1", "has_container": True})
        self.assertIs(entry["challenge"]["has_container"], True)

    def test_absent_flag_not_fabricated(self) -> None:
        entry = self._queue_add({"id": "unit-test-attach", "title": "旧客户端",
                                 "practice_ground_id": "g1"})
        self.assertNotIn("has_container", entry["challenge"])

class AgentWorkbenchTest(unittest.TestCase):
    def test_extract_flag(self) -> None:
        self.assertEqual(extract_flag("flag{a_b-1}"), "flag{a_b-1}")
        self.assertIsNone(extract_flag("无 flag"))
        self.assertIsNone(extract_flag("flag{跨\n行}"))

    def test_source_of(self) -> None:
        self.assertEqual(source_of({"source": {"type": "competition",
                                               "competition_id": "c1", "stage_id": "s1"}}),
                         ("competition", "c1", "s1"))
        self.assertEqual(source_of({}), ("practice", "", ""))

    def test_pick_next_skips_solved_choice_and_excluded(self) -> None:
        items = [
            {"id": "a", "is_solved": True},
            {"id": "b", "submission_type": "choice"},
            {"id": "c"},
            {"id": "d"},
        ]
        picked = pick_next(items, {"c"})
        self.assertEqual(picked["id"], "d")
        self.assertIsNone(pick_next(items, {"c", "d"}))

    def test_build_goal_contains_scope_and_constraints(self) -> None:
        goal = build_goal("time-travel", "题面描述", "http://1.2.3.4:8000",
                          [], "fast")
        self.assertIn("仅测试本题启动的远程环境", goal)
        self.assertIn("不要调用任何外部平台提交接口", goal)
        self.assertIn("http://1.2.3.4:8000", goal)
        self.assertIn("time-travel", goal)

class WorkbenchWebTest(unittest.TestCase):
    def test_index_and_state_without_token(self) -> None:
        from fastapi.testclient import TestClient

        with TestClient(app) as client:
            html = client.get("/").text
            self.assertIn("灵枢 × CTF 竞技场工作台", html)
            state = client.get("/api/state").json()
            self.assertIn("configured", state)
            self.assertIn("jobs", state)
            self.assertIn("auto", state)

    def test_challenges_require_token(self) -> None:
        from fastapi.testclient import TestClient

        # 临时清空 token，确保未配置时返回 400
        from workbench_ctf2_web import STATE

        previous = STATE["config"].ctf2_token
        STATE["config"].ctf2_token = ""
        try:
            with TestClient(app) as client:
                response = client.get("/api/challenges")
                self.assertEqual(response.status_code, 400)
        finally:
            STATE["config"].ctf2_token = previous


# ── 来源: test_workbench_nssctf.py — NSSCTF Agent Arena 工作台的纯本地协议测试（不访问网络）。 ──

def _attempt(state: str = "active", **problem_overrides) -> dict:
    problem = {
        "id": 200, "title": "example", "type": 1, "type_label": "Web",
        "content": "题目描述", "tag": ["web"], "rating": 1500,
        "container_enabled": True, "container": {"url": ["http://t:1"]},
        "annex": {"name": "a.zip", "size": 10, "url": "https://x/a.zip"},
    }
    problem.update(problem_overrides)
    return {"id": 100, "state_label": state, "wrong_count": 0,
            "max_wrong_count": 20, "remaining_seconds": 3500,
            "rating_delta": 0, "problem": problem}

class AttemptBriefTest(unittest.TestCase):
    def test_brief_flattens_problem(self) -> None:
        brief = attempt_brief(_attempt())
        self.assertEqual(brief["attempt_id"], 100)
        self.assertEqual(brief["state"], "active")
        p = brief["problem"]
        self.assertEqual(p["title"], "example")
        self.assertTrue(p["has_annex"])
        self.assertEqual(p["container_urls"], ["http://t:1"])

    def test_brief_none_attempt(self) -> None:
        self.assertIsNone(attempt_brief(None))

class ClientProtocolTest(unittest.TestCase):
    """NSSCTFClient.request 对 {code, data} 协议的解析（Mock transport）。"""

    def _client_with(self, status: int, payload: dict) -> NSSCTFClient:
        async def handler(request: httpx.Request) -> httpx.Response:  # noqa: ANN001
            return httpx.Response(status, json=payload)
        transport = httpx.MockTransport(handler)
        client = NSSCTFClient("nss_agent_test")
        client._transport = transport
        return client

    def _run(self, coro):  # noqa: ANN001
        return asyncio.run(coro)

    def test_ok_response_returns_data(self) -> None:
        nss = self._client_with(200, {"code": 200, "data": {"agent": {"id": 1}}})

        async def call() -> dict:
            async with httpx.AsyncClient(transport=nss._transport) as client:
                return await nss.current(client)
        self.assertEqual(self._run(call()), {"agent": {"id": 1}})

    def test_code_not_200_raises(self) -> None:
        nss = self._client_with(200, {"code": 400, "message": "no active"})

        async def call() -> None:
            async with httpx.AsyncClient(transport=nss._transport) as client:
                await nss.current(client)
        with self.assertRaises(NSSCTFError) as ctx:
            self._run(call())
        self.assertEqual(ctx.exception.code, 400)

    def test_http_401_raises_permission(self) -> None:
        nss = self._client_with(401, {"code": 401, "message": "bad token"})

        async def call() -> None:
            async with httpx.AsyncClient(transport=nss._transport) as client:
                await nss.current(client)
        with self.assertRaises(PermissionError):
            self._run(call())

    def test_submit_payload_carries_flag(self) -> None:
        captured: dict = {}
        nss = self._client_with(200, {"code": 200, "data": {"correct": True}})
        base_request = NSSCTFClient.request

        async def spy(self, client, method, path, payload=None, **kw):  # noqa: ANN001
            captured.update({"method": method, "path": path, "payload": payload})
            return await base_request(self, client, method, path, payload, **kw)
        NSSCTFClient.request = spy  # type: ignore[method-assign]
        try:
            async def call() -> dict:
                async with httpx.AsyncClient(transport=nss._transport) as client:
                    return await nss.submit_flag(client, 100, "NSSCTF{x}")
            data = self._run(call())
        finally:
            NSSCTFClient.request = base_request  # type: ignore[method-assign]
        self.assertTrue(data["correct"])
        self.assertEqual(captured["method"], "POST")
        self.assertEqual(captured["path"], "/skill/agent/arena/attempt/100/submit/")
        self.assertEqual(captured["payload"], {"flag": "NSSCTF{x}"})

class AnnexAndContainerTest(unittest.TestCase):
    def test_download_annex_writes_file(self) -> None:
        import shutil
        attempt_id = "unittest-nss-annex"

        async def handler(request: httpx.Request) -> httpx.Response:  # noqa: ANN001
            return httpx.Response(200, content=b"ZIPDATA")

        async def call() -> list:
            async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
                return await download_annex(
                    client, {"annex": {"name": "evil/../附件.zip", "url": "https://x/a.zip"}},
                    attempt_id)
        try:
            paths = asyncio.run(call())
            self.assertEqual(len(paths), 1)
            self.assertTrue(paths[0].read_bytes() == b"ZIPDATA")
            self.assertEqual(paths[0].parent, NSS_WORKDIR / attempt_id)
            self.assertNotIn("/", paths[0].name)   # 文件名净化
        finally:
            shutil.rmtree(NSS_WORKDIR / attempt_id, ignore_errors=True)

    def test_no_annex_returns_empty(self) -> None:
        async def call() -> list:
            async with httpx.AsyncClient() as client:
                return await download_annex(client, {"annex": {}}, "x")
        self.assertEqual(asyncio.run(call()), [])

    def test_containerless_returns_empty_immediately(self) -> None:
        class NeverCall:
            async def detail(self, *a, **k):  # noqa: ANN002, ANN003
                raise AssertionError("无容器题不应轮询详情")
        nss = NeverCall()
        urls = asyncio.run(wait_container_ready(
            nss, None, _attempt(container_enabled=False), polls=1))
        self.assertEqual(urls, [])

class WebRouteTest(unittest.TestCase):
    def test_nss_state_requires_token(self) -> None:
        from fastapi.testclient import TestClient
        from workbench_ctf2_web import STATE

        previous = STATE["config"].nssctf_token
        STATE["config"].nssctf_token = ""
        try:
            with TestClient(workbench_web_app()) as client:
                response = client.get("/api/nss/state")
                self.assertEqual(response.status_code, 400)
        finally:
            STATE["config"].nssctf_token = previous

    def test_console_has_nss_tab(self) -> None:
        from fastapi.testclient import TestClient
        with TestClient(workbench_web_app()) as client:
            html = client.get("/").text
        for fragment in ("NSSCTF 竞技场", "page-nss", "c-nsstoken", "nss-stream"):
            self.assertIn(fragment, html)

def workbench_web_app():  # noqa: ANN202
    import workbench_ctf2_web
    return workbench_ctf2_web.app
