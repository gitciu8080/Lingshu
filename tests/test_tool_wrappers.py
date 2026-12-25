"""工具封装（合并自 9 个历史测试文件）。

本文件由分批测试整合生成：各组用例保持原样，仅合并 import 与顶层命名，
重名符号以 `<来源模块>__<原名>` 前缀区分。
"""
from __future__ import annotations

from Tools.SageMath import _resolve_sage_command, execute_sagemath
from Tools.TonyDec import create_tonydec_tool
from Tools.Volatility import create_volatility_tools
from Tools.archive import SafeExtractError, safe_extract
from Tools.target import normalize_target
from Tools.third_party.tonydec.tonydec import (
    decrypt_content,
    tonyenc_header,
    tonyenc_key,
)
from agent.Attack import (
    _ANTSWORD_MCP_URL,
    _ANTSWORD_READ_ONLY_TOOLS,
    _ANTSWORD_TOOLS,
    _connect_antsword_mcp,
    close_attack_agent,
    select_antsword_tools,
)
from agent.Reserve import (
    _GDB_MCP_SOURCE,
    _GDB_RESTRICTED_ENTRY_TOOLS,
    _resolve_gdb_mcp_command,
)
from agent.categorize import webshell_terms_present
from integrations.antsword_service import AntSwordService
from main import _TEXTUAL_TOOL_CALL_RE
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from unittest.mock import patch
import integrations.antsword_service as service_module
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest
import zipfile


# ── 来源: test_volatility_tool.py — Volatility 2 安全封装测试。 ──

class _Process:
    returncode = 0

    def poll(self):
        return self.returncode

    def terminate(self):
        return None

    def kill(self):
        return None

    def wait(self):
        return 0

class VolatilityToolTest(unittest.IsolatedAsyncioTestCase):
    async def test_analyze_uses_python2_without_shell_and_authorized_image(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            image = root / "memory.raw"
            image.write_bytes(b"memory")
            tools = create_volatility_tools([root], timeout=30)
            analyze = next(tool for tool in tools if tool.name == "volatility_analyze")
            with patch("Tools.Volatility.subprocess.Popen", return_value=_Process()) as create_process:
                result = await analyze._func(
                    image_path="memory.raw",
                    plugin="pslist",
                    profile="Win7SP1x64",
                    plugin_options=["-p", "1234"],
                )
            self.assertTrue(result["ok"])
            command = create_process.call_args.args[0]
            self.assertIn("python2", Path(command[0]).name)
            self.assertIn(str(image), command)
            self.assertIn("pslist", command)
            self.assertIn("Win7SP1x64", command)

    async def test_path_escape_and_managed_options_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            root = Path(tmp)
            image = Path(outside) / "secret.raw"
            image.write_bytes(b"memory")
            analyze = next(
                tool for tool in create_volatility_tools([root])
                if tool.name == "volatility_analyze"
            )
            escaped = await analyze._func(image_path=str(image), plugin="pslist")
            self.assertFalse(escaped["ok"])
            self.assertIn("授权工作区", escaped["error"])

            local = root / "memory.raw"
            local.write_bytes(b"memory")
            blocked = await analyze._func(
                image_path=str(local),
                plugin="pslist",
                plugin_options=["--plugins=/tmp/evil"],
            )
            self.assertFalse(blocked["ok"])
            self.assertIn("禁止传入", blocked["error"])

    async def test_interactive_plugin_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "memory.raw"
            image.write_bytes(b"memory")
            analyze = next(
                tool for tool in create_volatility_tools([tmp])
                if tool.name == "volatility_analyze"
            )
            result = await analyze._func(image_path=str(image), plugin="volshell")
            self.assertFalse(result["ok"])
            self.assertIn("交互式插件", result["error"])


# ── 来源: test_sagemath_tool.py — SageMath systemd/Conda 环境解析与执行测试。 ──

class SageMathToolTest(unittest.TestCase):
    def test_explicit_sage_command_does_not_require_conda(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            executable = Path(tmp) / "sage"
            executable.write_text("#!/bin/sh\n", encoding="utf-8")
            executable.chmod(0o755)
            with patch.dict(os.environ, {"LINGSHU_SAGE_CMD": str(executable)}, clear=False):
                command, source = _resolve_sage_command()
            self.assertEqual(command, [str(executable.resolve())])
            self.assertTrue(source.startswith("direct:"))

    def test_execution_sets_isolated_dot_sage_and_uses_direct_command(self) -> None:
        captured: dict = {}

        def fake_run(command, **kwargs):
            captured["command"] = command
            captured["env"] = kwargs["env"]
            return subprocess.CompletedProcess(
                command,
                0,
                stdout=(
                    "// ** Could not find dynamic library: p_Procs_FieldIndep.so\n"
                    "// ** Singular will work properly, but much slower.\n"
                    "// ** See the INSTALL section in the Singular manual for details.\n"
                    "256\n"
                ),
                stderr="",
            )

        with patch("Tools.SageMath._resolve_sage_command", return_value=(["/opt/sage"], "direct:/opt/sage")):
            with patch("Tools.SageMath.subprocess.run", side_effect=fake_run):
                result = execute_sagemath("print(2^8)")
        self.assertEqual(result, "256")
        self.assertEqual(captured["command"][0], "/opt/sage")
        self.assertIn("DOT_SAGE", captured["env"])
        self.assertIn("lingshu-sage-", captured["env"]["DOT_SAGE"])

    def test_missing_config_reports_sage_instead_of_conda_only(self) -> None:
        with patch(
            "Tools.SageMath._resolve_sage_command",
            side_effect=FileNotFoundError("找不到 SageMath 可执行文件"),
        ):
            result = execute_sagemath("print(1)")
        self.assertIn("SageMath Config Error", result)
        self.assertIn("找不到 SageMath 可执行文件", result)

    def test_dangerous_code_is_blocked_before_execution(self) -> None:
        self.assertIn("BLOCKED", execute_sagemath("import os; os.system('id')"))

    @unittest.skipUnless(
        Path("/home/kali/miniconda3/envs/sage/bin/sage").is_file(),
        "部署环境未安装 SageMath",
    )
    def test_deployed_sage_smoke(self) -> None:
        self.assertEqual(execute_sagemath("print(2^8)", timeout=30), "256")


class SageMathAsyncToolTest(unittest.TestCase):
    """SageMath 异步适配：同步 subprocess.run 移出事件循环。

    回归（2026-12-26 实测）：AgentScope 的 FunctionTool.call 对同步函数直接
    在事件循环线程调用；execute_sagemath 内同步 subprocess.run 跑 30 分钟
    会把整个 FastAPI 事件循环堵死（/api/version 都超时，其它会话挂死）。
    """

    def test_async_wrapper_keeps_tool_name_and_is_coroutine(self) -> None:
        import inspect

        from Tools.SageMath import execute_sagemath_async
        from Tools.tooling import AllowedFunctionTool

        tool = AllowedFunctionTool(
            execute_sagemath_async, name="execute_sagemath", is_read_only=True,
        )
        self.assertEqual(tool.name, "execute_sagemath")
        self.assertTrue(inspect.iscoroutinefunction(tool._func))
        props = set((tool.input_schema or {}).get("properties") or {})
        self.assertEqual(props, {"code", "timeout"})
        # 描述与原工具一致（模型看到的工具说明不能变）
        self.assertIn("SageMath", tool.description)

    def test_async_wrapper_does_not_block_event_loop(self) -> None:
        import asyncio
        import time

        from Tools.SageMath import execute_sagemath_async
        import Tools.SageMath as sage_mod

        def fake_run(*_a, **_kw):
            time.sleep(0.3)
            return subprocess.CompletedProcess(["/opt/sage"], 0, stdout="42\n", stderr="")

        async def scenario() -> int:
            ticks = 0

            async def ticker() -> None:
                nonlocal ticks
                for _ in range(5):
                    await asyncio.sleep(0.05)
                    ticks += 1

            tick_task = asyncio.create_task(ticker())
            with patch.object(sage_mod, "_resolve_sage_command",
                              return_value=(["/opt/sage"], "direct:/opt/sage")), \
                 patch.object(sage_mod.subprocess, "run", side_effect=fake_run):
                result = await execute_sagemath_async("print(42)")
            await tick_task
            self.assertEqual(result, "42")
            return ticks

        ticks = asyncio.run(scenario())
        self.assertGreaterEqual(ticks, 3, f"事件循环被阻塞：ticks={ticks}")


# ── 来源: test_tonydec.py — TonyEnc 识别、解码与任务目录边界测试。 ──

def _encode_fixture(plaintext: bytes) -> bytes:
    """TonyDec 的 XOR 变换是自反的，用相同状态生成测试密文。"""
    data = bytearray(plaintext)
    p = 0
    for i in range(1, len(data), 2):
        p = (p + tonyenc_key[p] + i) % len(tonyenc_key)
        data[i] = data[i] ^ tonyenc_key[p] ^ 0xFF
    return tonyenc_header + bytes(data)

class TonyDecAlgorithmTest(unittest.TestCase):
    def test_known_header_and_roundtrip(self) -> None:
        self.assertEqual(tonyenc_header.hex(), "6688ff4f6886005611611618")
        plaintext = b"PK\x03\x04fixture-content\x00\xff"
        self.assertEqual(bytes(decrypt_content(_encode_fixture(plaintext))), plaintext)

    def test_non_tonyenc_returns_none(self) -> None:
        self.assertIsNone(decrypt_content(b"ordinary file"))

class TonyDecToolTest(unittest.IsolatedAsyncioTestCase):
    async def test_file_decode_returns_hash_and_writes_output(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="lingshu-tonydec-"))
        plaintext = b"\x7fELFdecoded-fixture"
        (root / "sample.enc").write_bytes(_encode_fixture(plaintext))
        tool = create_tonydec_tool(root)

        result = await tool(input_path="sample.enc", output_path="sample.dec")

        self.assertEqual((root / "sample.dec").read_bytes(), plaintext)
        self.assertIn('"decoded": 1', str(result))
        self.assertIn("sha256", str(result))

    async def test_rejects_output_outside_task_root(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="lingshu-tonydec-root-"))
        outside = Path(tempfile.mkdtemp(prefix="lingshu-tonydec-outside-"))
        (root / "sample.enc").write_bytes(_encode_fixture(b"data"))
        tool = create_tonydec_tool(root)
        with self.assertRaises(PermissionError):
            await tool(
                input_path="sample.enc",
                output_path=str(outside / "sample.dec"),
            )

    async def test_rejects_overwrite(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="lingshu-tonydec-overwrite-"))
        (root / "sample.enc").write_bytes(_encode_fixture(b"data"))
        (root / "sample.dec").write_bytes(b"existing")
        tool = create_tonydec_tool(root)
        with self.assertRaises(FileExistsError):
            await tool(input_path="sample.enc", output_path="sample.dec")


# ── 来源: test_archive_7z.py ──

@unittest.skipUnless(shutil.which("7z"), "需要 7z 命令")
class SevenZipExtractionTest(unittest.TestCase):
    def test_normalize_and_extract_7z(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "source"
            source.mkdir()
            (source / "flag.txt").write_text("NSSCTF{test}", encoding="utf-8")
            archive = root / "challenge.7z"
            subprocess.run(
                [shutil.which("7z"), "a", str(archive), "flag.txt"],
                cwd=source,
                check=True,
                capture_output=True,
            )

            self.assertEqual(normalize_target(str(archive)).kind, "archive")
            output = root / "output"
            manifest = safe_extract(archive, output)

            self.assertEqual(manifest.file_count, 1)
            self.assertEqual((output / "flag.txt").read_text(encoding="utf-8"), "NSSCTF{test}")

    def test_encrypted_7z_is_nonfatal_and_keeps_archive_as_target(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "secret.txt"
            source.write_text("secret", encoding="utf-8")
            archive = root / "encrypted.7z"
            subprocess.run(
                [shutil.which("7z"), "a", "-pknown-password", str(archive), source.name],
                cwd=root,
                check=True,
                capture_output=True,
            )

            output = root / "output"
            manifest = safe_extract(archive, output)

            self.assertTrue(manifest.encrypted)
            self.assertFalse(output.exists())

    def test_magic_detects_extensionless_7z(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "data.txt"
            source.write_text("data", encoding="utf-8")
            generated = root / "payload.7z"
            subprocess.run(
                [shutil.which("7z"), "a", "-t7z", str(generated), source.name],
                cwd=root,
                check=True,
                capture_output=True,
            )
            archive = root / "payload"
            generated.rename(archive)
            self.assertEqual(normalize_target(str(archive)).kind, "archive")

class ArchiveSafetyTest(unittest.TestCase):
    def test_corrupt_archive_is_normalized_and_leaves_no_output(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            archive = root / "broken.zip"
            archive.write_bytes(b"not a zip")
            output = root / "output"
            with self.assertRaises(SafeExtractError):
                safe_extract(archive, output)
            self.assertFalse(output.exists())

    def test_backslash_traversal_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            archive = root / "traversal.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr(r"..\evil.txt", "bad")
            with self.assertRaises(SafeExtractError):
                safe_extract(archive, root / "output")
            self.assertFalse((root / "evil.txt").exists())

    def test_duplicate_zip_member_is_rejected_without_partial_output(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            archive = root / "duplicate.zip"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("same.txt", "one")
                zf.writestr("same.txt", "two")
            output = root / "output"
            with self.assertRaises(SafeExtractError):
                safe_extract(archive, output)
            self.assertFalse(output.exists())

    def test_zip_symlink_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            archive = root / "symlink.zip"
            info = zipfile.ZipInfo("link")
            info.create_system = 3
            info.external_attr = 0o120777 << 16
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr(info, "target")
            with self.assertRaises(SafeExtractError):
                safe_extract(archive, root / "output")

    def test_tar_symlink_is_rejected_without_partial_output(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            archive = root / "symlink.tar"
            with tarfile.open(archive, "w") as tf:
                regular = tarfile.TarInfo("safe.txt")
                regular.size = 4
                tf.addfile(regular, io.BytesIO(b"safe"))
                link = tarfile.TarInfo("link")
                link.type = tarfile.SYMTYPE
                link.linkname = "/etc/passwd"
                tf.addfile(link)
            output = root / "output"
            with self.assertRaises(SafeExtractError):
                safe_extract(archive, output)
            self.assertFalse(output.exists())

    def test_extension_mismatch_uses_magic(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            archive = root / "actually-zip.7z"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("data.txt", "data")
            output = root / "output"
            manifest = safe_extract(archive, output)
            self.assertEqual(manifest.file_count, 1)
            self.assertEqual((output / "data.txt").read_text(), "data")


# ── 来源: test_webshell_terms.py — WebShell 线索判定：AntSword 选型与能力上下文共用的唯一实现。 ──

class WebshellTermsTest(unittest.TestCase):
    def test_positive_and_negative(self) -> None:
        self.assertTrue(webshell_terms_present("发现 webshell: /upload.php"))
        self.assertTrue(webshell_terms_present("shell 密码 abc123"))
        self.assertTrue(webshell_terms_present("蚁剑连接正常"))
        self.assertFalse(webshell_terms_present("未发现 webshell 线索"))
        self.assertFalse(webshell_terms_present("no webshell found"))
        self.assertFalse(webshell_terms_present(""))


# ── 来源: test_textual_tool_call.py — 文本化工具调用的识别边界（DSML 变体）。 ──
#    
#    2026-11-28 现场：在已结束会话里发消息，回复正文是
#    `<｜｜DSML｜｜ calls> <｜｜DSML｜｜ invoke name="spawn_expert">…`——模型想派工，
#    但那条路径（只读复盘问答）把工具面清空了，于是原生标记原样落进正文。
#    
#    主循环本来有一层「文本化工具调用」纠错重试，但正则只认 `<tool_call>` /
#    `<function=`，DeepSeek 的 DSML 标记完全不匹配，纠错梯子形同虚设。

class DsmlDetectionTest(unittest.TestCase):
    def test_detects_ascii_dsml_markup(self) -> None:
        text = '<||DSML|| calls><||DSML|| invoke name="spawn_expert">'
        self.assertIsNotNone(_TEXTUAL_TOOL_CALL_RE.search(text))

    def test_detects_fullwidth_dsml_markup(self) -> None:
        text = '<｜｜DSML｜｜ calls><｜｜DSML｜｜ invoke name="spawn_expert">'
        self.assertIsNotNone(_TEXTUAL_TOOL_CALL_RE.search(text))

    def test_detects_legacy_tag_forms(self) -> None:
        for text in ("<tool_call>", "<function=Read>", "…</function>"):
            self.assertIsNotNone(_TEXTUAL_TOOL_CALL_RE.search(text), text)

    def test_plain_text_mentioning_dsml_is_not_flagged(self) -> None:
        text = "复盘结论：本次攻击链使用了 DSML 编码的信道，未取得 shell。"
        self.assertIsNone(_TEXTUAL_TOOL_CALL_RE.search(text))


# ── 来源: test_antsword_service.py — AntSword API 生命周期托管测试。 ──

class _FakeProcess:
    pid = 4242
    returncode = None

    async def wait(self) -> int:
        self.returncode = 0
        return 0

class AntSwordServiceTest(unittest.IsolatedAsyncioTestCase):
    async def test_existing_service_is_reused_and_not_killed(self) -> None:
        service = AntSwordService()
        service.is_ready = AsyncMock(return_value=True)
        with patch("integrations.antsword_service.asyncio.create_subprocess_exec") as spawn:
            self.assertTrue(await service.start())
            await service.stop()
        spawn.assert_not_called()
        self.assertFalse(service.started_by_api)

    async def test_owned_process_group_is_stopped(self) -> None:
        with tempfile.TemporaryDirectory(prefix="lingshu-antsword-test-") as tmp:
            root = Path(tmp)
            executable = root / "AntSword"
            executable.write_bytes(b"test")
            executable.chmod(0o755)
            process = _FakeProcess()
            service = AntSwordService(executable, startup_timeout=1)
            service.is_ready = AsyncMock(side_effect=[False, True, False, False])

            with (
                patch.object(service_module, "_PROJECT_ROOT", root),
                patch.object(service, "_launch_command", return_value=[str(executable)]),
                patch(
                    "integrations.antsword_service.asyncio.create_subprocess_exec",
                    new=AsyncMock(return_value=process),
                ),
                patch("integrations.antsword_service.os.killpg") as killpg,
            ):
                self.assertTrue(await service.start())
                self.assertTrue(service.started_by_api)
                await service.stop()

            killpg.assert_called_once_with(4242, service_module.signal.SIGTERM)
            self.assertFalse(service.started_by_api)
            self.assertIsNone(service.process)


# ── 来源: test_attack_antsword_mcp.py — Attack 与 AntSword MCP 的接入契约测试。 ──

class AttackAntSwordMCPTest(unittest.IsolatedAsyncioTestCase):
    def test_complete_tool_contract(self) -> None:
        self.assertEqual(_ANTSWORD_MCP_URL, "http://127.0.0.1:30080/sse")
        self.assertEqual(len(_ANTSWORD_TOOLS), 37)
        self.assertEqual(len(set(_ANTSWORD_TOOLS)), 37)
        for required in (
            "shell_list", "shell_capabilities", "base_info", "cmd_exec",
            "file_dir", "db_query", "raw_request", "mcp_status",
        ):
            self.assertIn(required, _ANTSWORD_TOOLS)

    def test_webshell_signal_always_selects_complete_toolset(self) -> None:
        self.assertEqual(select_antsword_tools("发现 WebShell，先执行 shell_list"), _ANTSWORD_TOOLS)
        self.assertEqual(select_antsword_tools("未发现 WebShell"), ())

    async def test_connect_registers_all_tools_and_allows_existing_gate(self) -> None:
        tools = [
            SimpleNamespace(
                name=f"mcp__AntSword_Tool__{name}",
                is_read_only=False,
            )
            for name in _ANTSWORD_TOOLS
        ]
        client = SimpleNamespace(
            is_connected=False,
            connect=AsyncMock(),
            list_tools=AsyncMock(return_value=tools),
            close=AsyncMock(),
        )

        async def mark_connected() -> None:
            client.is_connected = True

        client.connect.side_effect = mark_connected
        approved = False
        with patch("agent.Attack.MCPClient", return_value=client) as factory:
            result_client, result_tools = await _connect_antsword_mcp(
                30,
                lambda: approved,
            )

        self.assertIs(result_client, client)
        self.assertEqual(result_tools, tools)
        by_name = {tool.name.rsplit("__", 1)[-1]: tool for tool in tools}
        self.assertTrue(by_name["shell_list"].is_read_only)
        self.assertFalse(by_name["cmd_exec"].is_read_only)
        read_decision = await by_name["shell_list"].check_permissions({}, None)
        denied = await by_name["cmd_exec"].check_permissions({}, None)
        self.assertEqual(read_decision.behavior.value, "allow")
        self.assertEqual(denied.behavior.value, "deny")
        approved = True
        allowed = await by_name["cmd_exec"].check_permissions({}, None)
        self.assertEqual(allowed.behavior.value, "allow")
        self.assertIn("shell_list", _ANTSWORD_READ_ONLY_TOOLS)
        kwargs = factory.call_args.kwargs
        self.assertEqual(kwargs["name"], "AntSword_Tool")
        self.assertEqual(kwargs["enable_tools"], list(_ANTSWORD_TOOLS))

    async def test_attack_cleanup_closes_only_its_mcp_session(self) -> None:
        client = SimpleNamespace(is_connected=True, close=AsyncMock())
        agent = SimpleNamespace(_antsword_mcp_client=client)
        await close_attack_agent(agent)
        client.close.assert_awaited_once()


# ── 来源: test_gdb_mcp_config.py — GDB MCP 静态接入契约测试（不启动外部进程）。 ──

class GDBMCPConfigTest(unittest.TestCase):
    def test_project_mcp_config_is_pinned_and_safe(self) -> None:
        root = Path(__file__).resolve().parents[1]
        config = json.loads((root / ".mcp.json").read_text(encoding="utf-8"))
        server = config["mcpServers"]["gdb-multi-mcp"]

        self.assertEqual(server["command"], "uvx")
        self.assertIn("--offline", server["args"])
        self.assertIn(_GDB_MCP_SOURCE, server["args"])
        self.assertNotIn("--unsafe", server["args"])
        self.assertEqual(
            config["mcpServers"]["antsword"]["url"],
            "http://127.0.0.1:30080/sse",
        )

    def test_scope_bypassing_session_entries_are_not_exposed_directly(self) -> None:
        self.assertTrue({
            "create_session",
            "attach",
            "load_core",
            "connect_target",
            "rr_record",
            "start_replay_session",
        }.issubset(_GDB_RESTRICTED_ENTRY_TOOLS))

    def test_uvx_launcher_exists(self) -> None:
        self.assertTrue(Path(_resolve_gdb_mcp_command()).is_file())
