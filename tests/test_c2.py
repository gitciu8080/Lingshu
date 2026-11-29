"""C2 通道（Metasploit RPC）的边界测试。

C2 权限比单次利用大，所以这里钉的是四道闸门：
- 没有操作员 C2 授权时任何动作都拒绝；
- payload / LHOST / lport / 输出路径都走白名单与校验；
- 会话对象必须通过 ScopeRegistry（越权主机在写命令之前就被拒）；
- msfrpcd 不可用时降级为 available=false，不抛异常污染任务。

传输层用 fake `_request` 注入，不需要真实 msfrpcd。
"""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from Tools import C2
from Tools.ScopeRegistry import ScopeRegistry
from core.TaskState import MissionState


def _mission(**kwargs) -> MissionState:
    defaults = dict(
        target="10.0.0.5", goal="授权渗透", authorized=True,
        session_id="sess-c2", mission_mode="authorized_pentest",
    )
    defaults.update(kwargs)
    return MissionState(**defaults)


class _FakeRpc:
    """按方法返回固定响应，并记录每次调用。"""

    def __init__(self, sessions: dict | None = None) -> None:
        self.calls: list[list] = []
        self.sessions = sessions if sessions is not None else {
            "1": {
                "type": "shell",
                "tunnel_peer": "10.0.0.5:4444",
                "via_exploit": "exploit/linux/http/demo",
                "info": "",
            },
        }
        self._reads = 0

    async def __call__(self, config, payload):
        self.calls.append(list(payload))
        method = payload[0]
        if method == "auth.login":
            return {"result": "success", "token": "tok-1"}
        if method == "core.version":
            return {"version": "6.4.0"}
        if method == "job.list":
            return {"0": "Exploit: multi/handler"}
        if method == "session.list":
            return dict(self.sessions)
        if method == "module.execute":
            return {"job_id": 0, "uuid": "uuid-1"}
        if method in {"session.shell_write", "session.meterpreter_run_single"}:
            return {}
        if method in {"session.shell_read", "session.meterpreter_read"}:
            self._reads += 1
            return {"data": "uid=0(root)\n" if self._reads == 1 else ""}
        if method in {"session.stop", "job.stop"}:
            return {}
        return {}

    def methods(self) -> list[str]:
        return [call[0] for call in self.calls]

    def args_for(self, method: str) -> list[list]:
        return [call for call in self.calls if call[0] == method]


class _C2Fixture(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        C2.reset_token_cache()
        self.mission = _mission(c2_approved=True)
        self.scope = ScopeRegistry()
        self.scope.add_base_target("10.0.0.5")
        self.config = C2.C2Config(
            url="http://127.0.0.1:55553/api/", username="msf", password="pw",
        )

    def tearDown(self) -> None:
        C2.reset_token_cache()


class ConfigTest(unittest.TestCase):
    def test_missing_password_disables_channel(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(C2.load_config())

    def test_password_enables_channel(self) -> None:
        with patch.dict(os.environ, {"MSF_RPC_PASSWORD": "pw"}, clear=True):
            config = C2.load_config()
        self.assertIsNotNone(config)
        self.assertEqual(config.username, "msf")
        self.assertIn("55553", config.url)


class ApprovalGateTest(_C2Fixture):
    async def test_actions_require_creation_time_approval(self) -> None:
        mission = _mission(c2_approved=False)
        fake = _FakeRpc()
        with patch.object(C2, "_request", fake):
            for call in (
                lambda: C2.start_listener("linux/x64/shell_reverse_tcp", "127.0.0.1", 4444, mission=mission, config=self.config),
                lambda: C2.list_sessions(mission=mission, config=self.config),
                lambda: C2.session_exec("1", "id", mission=mission, scope_registry=self.scope, config=self.config),
                lambda: C2.kill_session("1", mission=mission, scope_registry=self.scope, config=self.config),
                lambda: C2.generate_payload("linux/x64/shell_reverse_tcp", "127.0.0.1", 4444, root="/tmp", output="x", mission=mission),
            ):
                with self.assertRaises(C2.C2Error):
                    await call()
        self.assertEqual(fake.calls, [], "未授权时不得发出任何 RPC")

    async def test_rejection_message_points_to_task_creation(self) -> None:
        with self.assertRaises(C2.C2Error) as ctx:
            await C2.list_sessions(
                mission=_mission(c2_approved=False), config=self.config,
            )
        self.assertIn("创建任务", str(ctx.exception))


class ListenerTest(_C2Fixture):
    async def test_listener_uses_closed_payload_and_local_lhost(self) -> None:
        fake = _FakeRpc()
        with patch.object(C2, "_request", fake):
            result = await C2.start_listener(
                "linux/x64/shell_reverse_tcp", "127.0.0.1", 4444,
                mission=self.mission, config=self.config,
            )
        self.assertEqual(result["job_id"], "0")
        execute = fake.args_for("module.execute")[0]
        self.assertEqual(execute[0], "module.execute")
        self.assertEqual(execute[1], "tok-1")
        options = execute[4]
        self.assertEqual(options["PAYLOAD"], "linux/x64/shell_reverse_tcp")
        self.assertEqual(options["LHOST"], "127.0.0.1")
        self.assertEqual(options["LPORT"], 4444)

    async def test_listener_rejects_unknown_payload(self) -> None:
        with self.assertRaises(C2.C2Error):
            await C2.start_listener(
                "linux/x64/meterpreter/reverse_https", "127.0.0.1", 4444,
                mission=self.mission, config=self.config,
            )

    async def test_listener_rejects_foreign_lhost(self) -> None:
        with self.assertRaises(C2.C2Error) as ctx:
            await C2.start_listener(
                "linux/x64/shell_reverse_tcp", "203.0.113.9", 4444,
                mission=self.mission, config=self.config,
            )
        self.assertIn("本机", str(ctx.exception))


class SessionTest(_C2Fixture):
    async def test_out_of_scope_session_is_refused_before_command(self) -> None:
        fake = _FakeRpc(sessions={
            "9": {"type": "shell", "tunnel_peer": "203.0.113.9:4444"},
        })
        with patch.object(C2, "_request", fake):
            with self.assertRaises(C2.C2Error):
                await C2.session_exec(
                    "9", "id", mission=self.mission,
                    scope_registry=self.scope, config=self.config,
                )
        self.assertNotIn("session.shell_write", fake.methods())

    async def test_in_scope_session_executes_and_returns_output(self) -> None:
        fake = _FakeRpc()
        with patch.object(C2, "_request", fake):
            result = await C2.session_exec(
                "1", "id", mission=self.mission,
                scope_registry=self.scope, config=self.config,
                poll_interval=0,
            )
        self.assertEqual(result["host"], "10.0.0.5")
        self.assertIn("uid=0", result["output"])
        write = fake.args_for("session.shell_write")[0]
        self.assertEqual(write[3], "id\n", "shell_write 必须带换行")

    async def test_multiline_command_is_rejected(self) -> None:
        with self.assertRaises(C2.C2Error):
            await C2.session_exec(
                "1", "id\nwhoami", mission=self.mission,
                scope_registry=self.scope, config=self.config,
            )

    async def test_kill_session_checks_scope(self) -> None:
        fake = _FakeRpc(sessions={
            "9": {"type": "shell", "tunnel_peer": "203.0.113.9:4444"},
        })
        with patch.object(C2, "_request", fake):
            with self.assertRaises(C2.C2Error):
                await C2.kill_session(
                    "9", mission=self.mission,
                    scope_registry=self.scope, config=self.config,
                )
        self.assertNotIn("session.stop", fake.methods())


class PayloadGenerationTest(_C2Fixture):
    async def test_output_must_stay_inside_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(C2.C2Error):
                await C2.generate_payload(
                    "linux/x64/shell_reverse_tcp", "127.0.0.1", 4444,
                    root=tmp, output="../escape", mission=self.mission,
                )

    async def test_generate_writes_and_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            def fake_run(argv, timeout):
                target = Path(argv[argv.index("-o") + 1])
                target.write_bytes(b"\x7fELF-demo")
                return SimpleNamespace(returncode=0, stdout="", stderr="")

            with patch.object(C2, "_run_msfvenom", fake_run):
                result = await C2.generate_payload(
                    "linux/x64/shell_reverse_tcp", "127.0.0.1", 4444,
                    root=tmp, output="artifacts/a.elf", mission=self.mission,
                )
            self.assertEqual(result["path"], "artifacts/a.elf")
            self.assertEqual(result["size"], len(b"\x7fELF-demo"))
            self.assertEqual(len(result["sha256"]), 64)


class StatusTest(unittest.IsolatedAsyncioTestCase):
    async def test_status_degrades_without_config(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            status = await C2.status()
        self.assertFalse(status["available"])
        self.assertIn("凭据", status["error"])

    async def test_status_reports_jobs_and_sessions(self) -> None:
        fake = _FakeRpc()
        config = C2.C2Config("http://127.0.0.1:55553/api/", "msf", "pw", 5.0)
        with patch.object(C2, "_request", fake):
            status = await C2.status(config)
        self.assertTrue(status["available"])
        self.assertEqual(status["version"], "6.4.0")
        self.assertEqual(status["jobs"][0]["id"], "0")
        self.assertEqual(status["sessions"][0]["host"], "10.0.0.5")


class TokenFlowTest(_C2Fixture):
    async def test_login_once_and_token_reused(self) -> None:
        fake = _FakeRpc()
        with patch.object(C2, "_request", fake):
            await C2.list_sessions(mission=self.mission, config=self.config)
            await C2.list_sessions(mission=self.mission, config=self.config)
        methods = fake.methods()
        self.assertEqual(methods.count("auth.login"), 1)
        self.assertEqual(methods.count("session.list"), 2)


class ScopeArgumentScanTest(unittest.TestCase):
    def setUp(self) -> None:
        self.scope = ScopeRegistry()
        self.scope.add_base_target("10.0.0.5")

    def test_url_and_ip_port_and_host_key_are_scanned(self) -> None:
        bad = self.scope.arguments_out_of_scope({
            "url": "http://203.0.113.9/shell.php",
            "command": "curl http://198.51.100.7/x",
            "host": "203.0.113.10",
            "note": "10.0.0.5:8080",
        })
        self.assertEqual(
            sorted(bad), ["198.51.100.7", "203.0.113.10", "203.0.113.9"],
        )

    def test_in_scope_and_targetless_calls_pass(self) -> None:
        self.assertEqual(
            self.scope.arguments_out_of_scope({"url": "http://10.0.0.5/x"}),
            [],
        )
        self.assertEqual(self.scope.arguments_out_of_scope({}), [])
        self.assertEqual(
            self.scope.arguments_out_of_scope({"shell_id": "abc123"}), [],
        )


class MissionFieldsTest(unittest.TestCase):
    def test_c2_fields_round_trip(self) -> None:
        mission = _mission(c2_approved=True)
        mission.c2_actions.append({"action": "listener", "job_id": "0"})
        mission.record("operator", "c2_consent_granted", approved_by=1)
        self.assertTrue(mission.c2_approved)
        with tempfile.TemporaryDirectory() as tmp:
            from core.TaskState import MissionStore

            store = MissionStore(Path(tmp) / "mission.json")
            store.save(mission)
            restored = store.load()
        self.assertIsNotNone(restored)
        self.assertTrue(restored.c2_approved)
        self.assertEqual(restored.c2_actions[0]["job_id"], "0")


if __name__ == "__main__":
    unittest.main()


class OrchestratorC2ToolTest(unittest.IsolatedAsyncioTestCase):
    """工具注册面：进攻模式有 c2，IR/等保没有；未配置 msfrpcd 时优雅降级。"""

    def setUp(self) -> None:
        import asyncio
        import tempfile

        from agent.Orchestrator import create_orchestrator_agent
        from core.TaskState import MissionStore

        self._agents = {
            key: SimpleNamespace(name=name)
            for key, name in (
                ("recon", "Ethan"), ("attack", "Mike"), ("reserve", "Ryan"),
            )
        }
        self._temp = tempfile.TemporaryDirectory()
        self._store_path = Path(self._temp.name) / "mission.json"
        self._factory = create_orchestrator_agent
        self._store_cls = MissionStore
        self._asyncio = asyncio

    def tearDown(self) -> None:
        self._temp.cleanup()

    def _build(self, mission_mode: str):
        mission = MissionState(
            target="10.0.0.5", goal="评估", authorized=True,
            mission_mode=mission_mode,
        )
        return self._factory(
            model=SimpleNamespace(),
            recon_agent=self._agents["recon"],
            attack_agent=self._agents["attack"],
            reserve_agent=self._agents["reserve"],
            mission=mission,
            store=self._store_cls(self._store_path),
            event_callback=None,
            max_iters=5,
        )

    def _tool_names(self, agent) -> set[str]:
        schemas = self._asyncio.run(agent.toolkit.get_tool_schemas())
        if isinstance(schemas, dict) and "tools" in schemas:
            return {item["function"]["name"] for item in schemas["tools"]}
        return {item["function"]["name"] for item in schemas}

    def test_c2_registered_for_offensive_modes_only(self) -> None:
        self.assertIn("c2", self._tool_names(self._build("authorized_pentest")))
        self.assertIn("c2", self._tool_names(self._build("ctf")))
        self.assertNotIn("c2", self._tool_names(self._build("incident_response")))
        self.assertNotIn("c2", self._tool_names(self._build("mlps")))

    async def test_status_degrades_without_msfrpcd(self) -> None:
        agent = self._build("authorized_pentest")
        tool = await agent.toolkit.get_tool("c2")
        with patch.dict(os.environ, {}, clear=True):
            result = await tool.call(action="status")
        text = "".join(getattr(block, "text", str(block)) for block in result.content)
        self.assertIn("[C2 不可用]", text)


class DecodeTest(unittest.TestCase):
    """msfrpcd 用 msgpack bin 发字符串：不解码成 str 就拿不到 token。"""

    def test_bytes_keys_and_values_are_decoded(self) -> None:
        raw = {
            b"result": b"success",
            b"token": b"tok-1",
            b"nested": {b"k": [b"v", 1, True]},
        }
        self.assertEqual(
            C2._decode_rpc_value(raw),
            {"result": "success", "token": "tok-1", "nested": {"k": ["v", 1, True]}},
        )


class CreationAuthorizationTest(unittest.IsolatedAsyncioTestCase):
    """创建任务时的 c2_approved 必须贯通到 run_mission（作战台不再补授权）。"""

    def test_request_model_accepts_flag(self) -> None:
        from api import MissionStartRequest

        req = MissionStartRequest(target="10.0.0.5", c2_approved=True)
        self.assertTrue(req.c2_approved)
        self.assertFalse(
            MissionStartRequest(target="10.0.0.5").c2_approved,
            "默认必须是未授权",
        )

    async def test_run_and_cleanup_forwards_c2_approved(self) -> None:
        import asyncio
        from unittest.mock import AsyncMock

        import api

        captured: dict = {}

        async def fake_run_mission(**kwargs):
            captured.update(kwargs)
            return SimpleNamespace(
                phase=SimpleNamespace(value="completed"),
                success=True, flag=None, summary="",
            )

        ctx = api.SessionContext(
            session_id="sess-c2-forward", user_id=1, input_queue=asyncio.Queue(),
        )
        try:
            with patch.object(api, "run_mission", new=fake_run_mission), patch.object(
                api, "_flush_persistence", new=AsyncMock(),
            ), patch.object(api.ps, "submit", new=AsyncMock()), patch.object(
                api, "_save_long_term_memory", lambda *a, **k: None,
            ):
                await api._run_and_cleanup(
                    "sess-c2-forward", ctx, "10.0.0.5", "g", "Min", "deepseek",
                    lambda *a, **k: None, c2_approved=True,
                )
        finally:
            api._terminal_contexts.pop("sess-c2-forward", None)
            api._active_sessions.pop("sess-c2-forward", None)

        self.assertIs(captured.get("c2_approved"), True)


class CaptainC2ToolTest(unittest.IsolatedAsyncioTestCase):
    """快速模式与标准模式共用 c2 工具；按任务模式注册，授权仍看创建勾选。"""

    def setUp(self) -> None:
        import tempfile

        self._temp = tempfile.TemporaryDirectory()
        self._workdir = self._temp.name
        self._experts = {
            name: SimpleNamespace(name=name)
            for name in ("attack", "reverse", "triage", "recon", "analysis")
        }

    def tearDown(self) -> None:
        self._temp.cleanup()

    def _build(self, mission_mode: str, *, qa_readonly: bool = False):
        from agent.Captain import create_fast_captain_agent
        from core.TaskState import MissionStore

        mission = MissionState(
            target="10.0.0.5", goal="快速任务", authorized=True,
            mission_mode=mission_mode, c2_approved=True,
        )
        return create_fast_captain_agent(
            model=SimpleNamespace(),
            experts=self._experts,
            mission=mission,
            store=MissionStore(Path(self._temp.name) / "mission.json"),
            event_callback=None,
            target="10.0.0.5",
            workdir=self._workdir,
            timeout=5,
            max_iters=5,
            qa_readonly=qa_readonly,
        )

    def _tool_names(self, agent) -> set[str]:
        import asyncio

        schemas = asyncio.run(agent.toolkit.get_tool_schemas())
        if isinstance(schemas, dict) and "tools" in schemas:
            return {item["function"]["name"] for item in schemas["tools"]}
        return {item["function"]["name"] for item in schemas}

    def test_registered_for_offensive_modes_only(self) -> None:
        self.assertIn("c2", self._tool_names(self._build("ctf")))
        self.assertIn("c2", self._tool_names(self._build("authorized_pentest")))
        self.assertIn("c2", self._tool_names(self._build("hybrid_taskbook")))
        self.assertNotIn("c2", self._tool_names(self._build("incident_response")))
        self.assertNotIn("c2", self._tool_names(self._build("mlps")))

    def test_qa_readonly_has_no_c2(self) -> None:
        self.assertNotIn("c2", self._tool_names(self._build("ctf", qa_readonly=True)))

    async def test_status_degrades_without_msfrpcd(self) -> None:
        agent = self._build("ctf")
        tool = await agent.toolkit.get_tool("c2")
        with patch.dict(os.environ, {}, clear=True):
            result = await tool.call(action="status")
        text = "".join(getattr(block, "text", str(block)) for block in result.content)
        self.assertIn("[C2 不可用]", text)
