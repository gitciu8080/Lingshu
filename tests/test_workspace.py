"""工作区服务（合并自 3 个历史测试文件）。

本文件由分批测试整合生成：各组用例保持原样，仅合并 import 与顶层命名，
重名符号以 `<来源模块>__<原名>` 前缀区分。
"""
from __future__ import annotations

from Tools.workspace_tools import create_workspace_tools
from Tools.workspace_tools import create_workspace_tools, _resolve_within
from core.api_workspace import list_artifacts, resolve_artifact_path, workspace_summary
from core.workspace_service import WorkspaceService
from pathlib import Path
import tempfile
import unittest


# ── 来源: test_workspace_service.py — Workspace 服务测试：目录隔离、blob 隔离、TTL、删除语义。 ──
#    
#    覆盖计划验收项：
#    - 隔离测试：同一用户两个会话、不同用户同一目标均得到不同物理目录，
#      不能通过 Workspace 文件工具访问彼此产物。
#    - 删除测试：删除只影响所属 Workspace；共享 blob 保留。

def _service() -> WorkspaceService:
    return WorkspaceService(Path(tempfile.mkdtemp(prefix="lingshu-ws-test-")))

class WorkspaceIdTest(unittest.TestCase):
    def test_user_session_id_is_deterministic(self) -> None:
        svc = _service()
        self.assertEqual(svc.workspace_id(7, "abc123"), "u7-abc123")
        self.assertEqual(svc.workspace_id(7, "abc123"), "u7-abc123")

    def test_cli_session_uses_cli_namespace(self) -> None:
        svc = _service()
        self.assertEqual(svc.workspace_id(None, "abc123"), "cli-abc123")

    def test_same_session_same_user_shares_physical_dir(self) -> None:
        svc = _service()
        self.assertEqual(
            svc.workspace_dir(7, "abc123"),
            svc.root / "sessions" / "u7" / "abc123",
        )
        self.assertEqual(
            svc.workspace_dir(None, "abc123"),
            svc.root / "sessions" / "cli" / "abc123",
        )

    def test_same_user_two_sessions_get_different_dirs(self) -> None:
        svc = _service()
        self.assertNotEqual(
            svc.workspace_dir(7, "session-a"),
            svc.workspace_dir(7, "session-b"),
        )

    def test_different_users_same_session_get_different_dirs(self) -> None:
        svc = _service()
        self.assertNotEqual(
            svc.workspace_dir(1, "abc123"),
            svc.workspace_dir(2, "abc123"),
        )

class WorkspaceLifecycleTest(unittest.IsolatedAsyncioTestCase):
    async def test_local_workspace_uses_deterministic_service_id(self) -> None:
        svc = _service()
        try:
            ws = await svc.get(12, "stable-session")
            self.assertEqual(ws.workspace_id, "u12-stable-session")
        finally:
            await svc.close_all()

    async def test_get_initializes_and_caches(self) -> None:
        svc = _service()
        ws1 = await svc.get(7, "sess-1")
        ws2 = await svc.get(7, "sess-1")
        self.assertIs(ws1, ws2)  # 缓存命中返回同一实例
        workdir = svc.workspace_dir(7, "sess-1")
        self.assertTrue(workdir.is_dir())
        for sub in ("input", "artifacts", "reports", "mission"):
            self.assertTrue((workdir / sub).is_dir(), f"缺少业务目录 {sub}")
        await svc.close_all()

    async def test_offload_writes_into_session_dir(self) -> None:
        from agentscope.message import AssistantMsg

        svc = _service()
        ws = await svc.get(3, "sess-1")
        try:
            await ws.offload_context(
                "mission-1-recon",
                [AssistantMsg(name="recon", content="探测结果")],
            )
            jsonl = (
                svc.workspace_dir(3, "sess-1")
                / "sessions" / "mission-1-recon" / "context.jsonl"
            )
            self.assertTrue(jsonl.is_file())
        finally:
            await svc.close_all()

    async def test_close_idle_keeps_disk_data(self) -> None:
        from agentscope.message import AssistantMsg

        svc = WorkspaceService(
            Path(tempfile.mkdtemp(prefix="lingshu-ws-ttl-")),
            idle_ttl_seconds=0.0,
        )
        ws = await svc.get(3, "sess-ttl")
        await ws.offload_context("probe", [AssistantMsg(name="p", content="x")])
        workdir = svc.workspace_dir(3, "sess-ttl")
        jsonl = workdir / "sessions" / "probe" / "context.jsonl"
        self.assertTrue(jsonl.is_file())

        closed = await svc.close_idle()
        self.assertEqual(closed, 1)  # TTL=0 → 立即过期并关闭
        self.assertTrue(jsonl.is_file(), "TTL close 不得删除磁盘文件")
        self.assertEqual(len(svc._cache), 0)
        await svc.close_all()

class BlobStoreTest(unittest.IsolatedAsyncioTestCase):
    async def test_put_blob_is_content_addressed(self) -> None:
        svc = _service()
        d1 = svc.put_blob(b"hello world")
        d2 = svc.put_blob(b"hello world")
        self.assertEqual(d1, d2)
        self.assertTrue(svc.blob_path(d1).is_file())
        await svc.close_all()

    async def test_link_input_isolates_writes(self) -> None:
        svc = _service()
        digest = svc.put_blob(b"attachment-bytes")
        target_a = svc.link_input(1, "sess-a", digest, "task.zip")
        target_b = svc.link_input(2, "sess-b", digest, "task.zip")
        # 不同会话得到不同物理文件
        self.assertNotEqual(target_a, target_b)
        self.assertTrue(target_a.is_file())
        self.assertTrue(target_b.is_file())
        # 会话 A 的写入不影响会话 B（隔离写）
        target_a.write_bytes(b"modified-in-a")
        self.assertEqual(target_b.read_bytes(), b"attachment-bytes")
        # blob 本身不受影响
        self.assertEqual(svc.blob_path(digest).read_bytes(), b"attachment-bytes")
        await svc.close_all()

    async def test_link_input_strips_path_components(self) -> None:
        svc = _service()
        digest = svc.put_blob(b"data")
        target = svc.link_input(1, "s", digest, "../../evil.sh")
        self.assertEqual(target.name, f"{digest[:12]}_evil.sh")
        self.assertTrue(target.is_file())
        await svc.close_all()

    async def test_remove_blob_respects_reference(self) -> None:
        svc = _service()
        digest = svc.put_blob(b"shared")
        svc.remove_blob_if_unreferenced(digest, referenced=True)
        self.assertTrue(svc.blob_path(digest).is_file(), "有引用不得删除")
        svc.remove_blob_if_unreferenced(digest, referenced=False)
        self.assertFalse(svc.blob_path(digest).exists(), "无引用应删除")
        await svc.close_all()

class DeleteSemanticsTest(unittest.IsolatedAsyncioTestCase):
    async def test_delete_moves_only_own_workspace_to_trash(self) -> None:
        svc = _service()
        await svc.get(7, "sess-keep")
        await svc.get(7, "sess-del")

        trash_path = await svc.delete(7, "sess-del")
        # 原目录已不在，trash 中有原子移动后的副本
        self.assertFalse(svc.workspace_dir(7, "sess-del").exists())
        self.assertTrue(trash_path.is_dir())
        self.assertTrue(trash_path.parent == svc.root / "trash")
        # 其他会话不受影响
        self.assertTrue(svc.workspace_dir(7, "sess-keep").exists())
        # 缓存条目已移除
        self.assertNotIn("u7-sess-del", svc._cache)
        await svc.close_all()

    async def test_delete_unknown_workspace_raises(self) -> None:
        svc = _service()
        with self.assertRaises(FileNotFoundError):
            await svc.delete(7, "no-such-session")


# ── 来源: test_workspace_tools.py — Workspace 受限工具测试：Read/Glob/Grep 的功能与路径逃逸防护。 ──

def _text(result) -> str:
    """从 ToolChunk 中提取文本内容（2.0.6 工具统一返回 ToolChunk）。"""
    blocks = getattr(result, "content", None)
    if isinstance(blocks, list):
        return "\n".join(b.text for b in blocks if hasattr(b, "text"))
    return str(result)

def _workspace() -> tuple[Path, list]:
    workdir = Path(tempfile.mkdtemp(prefix="lingshu-wtools-"))
    (workdir / "input").mkdir()
    (workdir / "input" / "note.txt").write_text("hello 灵枢\nflag{test}\n", encoding="utf-8")
    (workdir / "input" / "data.bin").write_bytes(b"\x00\x01\x02binary")
    tools = {t.name: t for t in create_workspace_tools(workdir)}
    return workdir, tools

class WorkspaceReadTest(unittest.IsolatedAsyncioTestCase):
    async def test_read_relative_file(self) -> None:
        _, tools = _workspace()
        result = _text(await tools["workspace_read"](path="input/note.txt"))
        self.assertIn("hello 灵枢", result)
        self.assertIn("flag{test}", result)

    async def test_read_absolute_path_escape_rejected(self) -> None:
        _, tools = _workspace()
        with self.assertRaises(PermissionError):
            await tools["workspace_read"](path="/etc/passwd")

    async def test_read_dotdot_escape_rejected(self) -> None:
        _, tools = _workspace()
        with self.assertRaises(PermissionError):
            await tools["workspace_read"](path="../../etc/passwd")

    async def test_read_symlink_escape_rejected(self) -> None:
        workdir, tools = _workspace()
        # 工作区内创建指向 /etc/passwd 的符号链接
        (workdir / "input" / "evil_link.txt").symlink_to("/etc/passwd")
        with self.assertRaises(PermissionError):
            await tools["workspace_read"](path="input/evil_link.txt")

    async def test_read_missing_file_raises(self) -> None:
        _, tools = _workspace()
        with self.assertRaises(FileNotFoundError):
            await tools["workspace_read"](path="no/such.txt")

class WorkspaceGlobTest(unittest.IsolatedAsyncioTestCase):
    async def test_glob_returns_relative_paths(self) -> None:
        _, tools = _workspace()
        result = _text(await tools["workspace_glob"](pattern="input/*.txt"))
        self.assertIn("input/note.txt", result)
        self.assertNotIn(str(Path("input/note.txt").resolve()), result)  # 非绝对路径

    async def test_glob_absolute_pattern_rejected(self) -> None:
        _, tools = _workspace()
        with self.assertRaises(PermissionError):
            await tools["workspace_glob"](pattern="/etc/*")

    async def test_glob_no_match(self) -> None:
        _, tools = _workspace()
        self.assertEqual(_text(await tools["workspace_glob"](pattern="*.none")), "(无匹配)")

class WorkspaceGrepTest(unittest.IsolatedAsyncioTestCase):
    async def test_grep_finds_line_with_location(self) -> None:
        _, tools = _workspace()
        result = _text(await tools["workspace_grep"](pattern="flag\\{test\\}"))
        self.assertIn("input/note.txt:2:flag{test}", result)

    async def test_grep_skips_binary(self) -> None:
        _, tools = _workspace()
        result = _text(await tools["workspace_grep"](pattern="binary"))
        self.assertEqual(result, "(无匹配)")

    async def test_grep_escape_rejected(self) -> None:
        _, tools = _workspace()
        with self.assertRaises(PermissionError):
            await tools["workspace_grep"](pattern="x", path="../..")

class ResolveWithinTest(unittest.TestCase):
    def test_resolve_keeps_inside_root(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="lingshu-resolve-"))
        (root / "sub").mkdir()
        target = _resolve_within(root, "sub")
        self.assertTrue(target.is_relative_to(root.resolve()))

    def test_resolve_rejects_outside(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="lingshu-resolve-"))
        with self.assertRaises(PermissionError):
            _resolve_within(root, "..")


# ── 来源: test_workspace_isolation.py — 阶段 2 集成测试：跨会话产物隔离 + 归档输入隔离 + 删除后产物不可见。 ──
#    
#    覆盖计划验收项：
#    - 隔离测试：同一用户两个会话、不同用户同一目标均得到不同物理目录，
#      不能通过 Workspace 文件工具访问彼此产物。
#    - 归档测试：同一附件创建两个会话，输入一致但修改和分析产物互不影响。
#    - 删除测试：删除会话后 artifacts 接口不再返回产物。

def _test_workspace_isolation__text(result) -> str:
    blocks = getattr(result, "content", None)
    if isinstance(blocks, list):
        return "\n".join(b.text for b in blocks if hasattr(b, "text"))
    return str(result)

class CrossSessionIsolationTest(unittest.IsolatedAsyncioTestCase):
    async def _session(self, svc, user_id, session_id):
        ws = await svc.get(user_id, session_id)
        tools = {t.name: t for t in create_workspace_tools(svc.workspace_dir(user_id, session_id))}
        return ws, tools

    async def test_workspace_tools_cannot_see_other_session_artifacts(self) -> None:
        svc = WorkspaceService(Path(tempfile.mkdtemp(prefix="lingshu-iso-")))
        try:
            _, tools_a = await self._session(svc, 1, "sess-a")
            await self._session(svc, 1, "sess-b")

            # 会话 A 写一个产物，会话 B 写另一个
            artifact_a = svc.artifacts_dir(1, "sess-a") / "recon" / "tool-0001"
            artifact_a.mkdir(parents=True)
            (artifact_a / "stdout.txt").write_text("session-a-secret", encoding="utf-8")
            artifact_b = svc.artifacts_dir(1, "sess-b") / "recon" / "tool-0001"
            artifact_b.mkdir(parents=True)
            (artifact_b / "stdout.txt").write_text("session-b-secret", encoding="utf-8")

            # 会话 A 的工具看不到会话 B 的产物
            glob_result = _test_workspace_isolation__text(await tools_a["workspace_glob"](pattern="**/*.txt"))
            self.assertIn("artifacts/recon/tool-0001/stdout.txt", glob_result)
            self.assertNotIn("session-b-secret", glob_result)
            self.assertIn("session-a-secret", _test_workspace_isolation__text(await tools_a["workspace_read"](path="artifacts/recon/tool-0001/stdout.txt")))
            with self.assertRaises(PermissionError):
                await tools_a["workspace_read"](path="../u1/sess-b/artifacts/recon/tool-0001/stdout.txt")
        finally:
            await svc.close_all()

    async def test_same_attachment_inputs_are_isolated(self) -> None:
        """同一附件 blob 链接到两个会话：输入内容一致但修改互不影响。"""
        svc = WorkspaceService(Path(tempfile.mkdtemp(prefix="lingshu-arch-")))
        try:
            digest = svc.put_blob(b"attachment-content")
            in_a = svc.link_input(1, "sess-a", digest, "task.zip")
            in_b = svc.link_input(2, "sess-b", digest, "task.zip")
            self.assertEqual(in_a.read_bytes(), in_b.read_bytes())

            # 会话 A 修改自己的 input（分析过程），B 与 blob 不受影响
            in_a.write_bytes(b"modified-by-a")
            self.assertEqual(in_b.read_bytes(), b"attachment-content")
            self.assertEqual(svc.blob_path(digest).read_bytes(), b"attachment-content")

            # 会话 A 的 workspace 摘要只统计自身产物
            await svc.get(1, "sess-a")
            summary_a = workspace_summary(svc, 1, "sess-a")
            self.assertIsNotNone(summary_a)
            self.assertEqual(summary_a["workspace_id"], "u1-sess-a")
        finally:
            await svc.close_all()

class DeleteVisibilityTest(unittest.IsolatedAsyncioTestCase):
    async def test_artifacts_gone_after_delete(self) -> None:
        svc = WorkspaceService(Path(tempfile.mkdtemp(prefix="lingshu-del-")))
        try:
            await svc.get(1, "sess-del")
            art = svc.artifacts_dir(1, "sess-del") / "recon" / "tool-0001"
            art.mkdir(parents=True)
            (art / "stdout.txt").write_text("x" * 100, encoding="utf-8")

            before = list_artifacts(svc, 1, "sess-del")
            self.assertGreater(len(before), 0)

            await svc.delete(1, "sess-del")

            after = list_artifacts(svc, 1, "sess-del")
            self.assertEqual(after, [])
            self.assertIsNone(workspace_summary(svc, 1, "sess-del"))
            with self.assertRaises(FileNotFoundError):
                resolve_artifact_path(svc, 1, "sess-del", "artifacts/recon/tool-0001/stdout.txt")
        finally:
            await svc.close_all()

    async def test_artifact_path_escape_rejected(self) -> None:
        svc = WorkspaceService(Path(tempfile.mkdtemp(prefix="lingshu-esc-")))
        try:
            await svc.get(1, "sess-esc")
            with self.assertRaises(PermissionError):
                resolve_artifact_path(svc, 1, "sess-esc", "../../../etc/passwd")
        finally:
            await svc.close_all()
