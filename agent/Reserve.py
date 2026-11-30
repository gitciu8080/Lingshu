"""逆向分析 Agent — 通过 IDA MCP 对二进制文件执行反编译分析。

流程：
  1. idalib-mcp 通过 stdio 启动并连接
  2. 调用 idb_open 打开二进制并取得 database 会话 ID
  3. 所有分析工具携带 database，完成后调用 idb_close
"""
from __future__ import annotations
from agent.prompt_loader import load_prompt

import asyncio
import hashlib
import os
import shutil
from pathlib import Path

from agentscope.agent import Agent, ReActConfig
from agentscope.mcp import MCPClient, StdioMCPConfig
from agentscope.message import UserMsg
from agentscope.tool import ToolGroup

from agent.Attack import _build_skill_list
from Tools.IntelPwn import create_intelpwn_tool
from Tools.ScopeRegistry import ScopeRegistry
from Tools.tooling import (
    AgentMaxIterationsError,
    AllowedFunctionTool,
    StrictJSONToolkit,
    create_scoped_shell_tool,
    run_interruptible_agent_reply,
    run_expert_reply_with_continuation,
)
from Tools.tool_catalog import append_capability_summary, create_tool_catalog_tools
from Tools.Vision import create_vision_analysis_tool
from agent.experts import REVERSE_EXPERT

RESERVE_SYS_PROMPT = load_prompt("RESERVE")


_GDB_MCP_SOURCE = (
    "git+https://github.com/Mistyovo/gdb-multi-mcp"
    "@6e8048b8e933bbbae79b6da16fe69249f56fe30d"
)
_IDA_READ_ONLY_TOOLS = [
    "server_health", "lookup_funcs", "int_convert", "list_funcs", "func_query",
    "list_globals", "entity_query", "imports", "imports_query", "find_regex",
    "search_text", "decompile", "disasm", "func_profile", "analyze_batch",
    "xrefs_to", "xref_query", "xrefs_to_field", "callees", "find_bytes",
    "basic_blocks", "find", "insn_query", "export_funcs", "callgraph",
    "get_bytes", "get_int", "get_string", "get_global_value", "read_struct",
    "search_structs", "type_query", "type_inspect", "stack_frame",
    "survey_binary", "analyze_function", "analyze_component", "trace_data_flow",
    "make_signature", "make_signature_for_function", "make_signature_for_range",
    "find_xref_signatures", "idb_open", "idb_list", "idb_close",
]

_IDA_CORE_TOOLS = (
    "server_health", "list_funcs", "imports", "find_regex", "search_text",
    "decompile", "disasm", "func_profile", "xrefs_to", "callees",
    "basic_blocks", "get_bytes", "get_string", "survey_binary",
    "analyze_function", "idb_open", "idb_list", "idb_close",
)
_IDA_PROFILE_EXTRAS: dict[str, tuple[str, ...]] = {
    "pwn": (
        "find_bytes", "get_int", "stack_frame", "trace_data_flow",
        "make_signature_for_function", "find_xref_signatures",
    ),
    "malware": (
        "list_globals", "get_global_value", "callgraph", "analyze_component",
        "search_structs", "type_inspect", "read_struct",
    ),
    "reverse": ("entity_query", "func_query", "xref_query", "analyze_batch"),
}

_GDB_CORE_TOOLS = (
    "create_session", "load_core", "close_session", "list_sessions",
    "set_breakpoint", "delete_breakpoint", "run", "continue", "step",
    "next", "finish", "interrupt", "registers", "read_memory",
    "disassemble", "backtrace", "threads", "context",
)

# 这些入口可以越过灵枢的文件/网络范围控制，因此不直接暴露。受支持的本地
# 会话入口由下方 gdb_create_session / gdb_load_core 包装并执行路径校验。
_GDB_RESTRICTED_ENTRY_TOOLS = frozenset({
    "create_session",
    "attach",
    "load_core",
    "connect_target",
    "rr_record",
    "start_replay_session",
})


def _resolve_ida_dir() -> Path:
    """解析 IDA 安装目录，优先使用环境变量，避免绑定客户用户名。"""
    configured = os.getenv("LINGSHU_IDA_DIR", os.getenv("IDADIR", "")).strip()
    if configured:
        candidate = Path(configured).expanduser().resolve()
        if candidate.is_dir():
            return candidate
        raise RuntimeError(f"IDA 安装目录不存在: {configured}")
    for command in ("idat", "idat64", "ida"):
        resolved = shutil.which(command)
        if resolved:
            return Path(resolved).resolve().parent
    # 兼容常见的用户目录安装，但不绑定具体用户名或版本号。
    for candidate in sorted(Path.home().glob("ida-pro-*"), reverse=True):
        if (candidate / "idat").is_file() or (candidate / "idat64").is_file():
            return candidate.resolve()
    raise RuntimeError(
        "未找到 IDA 安装目录；请设置 LINGSHU_IDA_DIR（或 IDADIR）",
    )


def _resolve_idalib_mcp_command() -> str:
    """解析 IDA MCP 启动器，优先使用环境变量，其次查找 PATH。"""
    configured = os.getenv("LINGSHU_IDALIB_MCP_COMMAND", "").strip()
    if configured:
        candidate = Path(configured).expanduser()
        resolved = str(candidate.resolve()) if candidate.is_file() else shutil.which(configured)
        if resolved:
            return resolved
        raise RuntimeError(f"IDA MCP 启动器不存在: {configured}")
    resolved = shutil.which("idalib-mcp")
    if resolved:
        return resolved
    # systemd 通常不会继承交互式 shell 的 PATH；兼容 uv/pip 用户级安装目录。
    for candidate in (
        Path.home() / ".local" / "bin" / "idalib-mcp",
        Path.home() / ".local" / "bin" / "idalib-mcp.exe",
    ):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate.resolve())
    raise RuntimeError(
        "未找到 idalib-mcp；请设置 LINGSHU_IDALIB_MCP_COMMAND 或将其加入 PATH",
    )


def _resolve_gdb_mcp_command() -> str:
    """返回固定安装的 GDB MCP 启动器，支持环境变量覆盖。"""
    configured = os.getenv("LINGSHU_GDB_MCP_COMMAND", "").strip()
    if configured:
        candidate = Path(configured).expanduser()
        if candidate.is_file():
            return str(candidate.resolve())
        resolved = shutil.which(configured)
        if resolved:
            return resolved
        raise RuntimeError(f"GDB MCP 启动器不存在: {configured}")

    # 优先使用已安装并缓存依赖的固定可执行文件，避免 systemd 环境下
    # 通过 uvx --offline 重新解析依赖导致 MCP 子进程立即退出。
    resolved = shutil.which("gdb-multi-mcp")
    if resolved:
        return resolved
    for candidate in (
        Path.home() / ".local" / "bin" / "gdb-multi-mcp",
        Path.home() / ".local" / "bin" / "gdb-multi-mcp.exe",
    ):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate.resolve())

    uvx_command = os.getenv("LINGSHU_UVX_COMMAND", "").strip()
    resolved = shutil.which(uvx_command) if uvx_command else shutil.which("uvx")
    if resolved:
        return resolved
    for candidate in (
        Path.home() / ".local" / "bin" / "uvx",
        Path.home() / ".local" / "bin" / "uvx.exe",
    ):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate.resolve())
    raise RuntimeError(
        "未找到 gdb-multi-mcp 或 uvx；请先安装 uv，再运行: "
        "uv tool install --from git+https://github.com/Mistyovo/gdb-multi-mcp "
        "gdb-multi-mcp",
    )


async def create_reverse_agent(
    model,
    analysis_agent: Agent,
    target: str,
    project_dir: str | Path,
    timeout: int,
    category_decision: dict | None = None,
    scope_registry: ScopeRegistry | None = None,
    max_iters: int = 20,
    event_callback=None,
    *,
    offloader=None,
    context_config=None,
    state=None,
    artifact_root: str | Path | None = None,
    vision_model=None,
    vision_roots: tuple[str | Path, ...] = (),
    enable_gdb: bool = True,
    command_workdir: str | Path | None = None,
    mission=None,
    store=None,
    analysis_lock=None,
    judge=None,
) -> Agent:
    async def analysis(service_info: str) -> str:
        """委托 Analysis 专家研判真实证据。

        Args:
            service_info: Recon 得到的文件信息和初步结论。
        """
        # O10：与 Attack 共享同一 Analysis 实例；后台 Reserve 与前台 Attack
        # 同时委托时必须经共享锁串行（Agent state 无并发保护）。
        try:
            if analysis_lock is not None:
                async with analysis_lock:
                    text = await run_expert_reply_with_continuation(
                        analysis_agent,
                        UserMsg(name="Reserve", content=service_info),
                        prefix="[Analysis] ",
                        on_event=event_callback,
                        label="Analysis",
                    )
            else:
                text = await run_expert_reply_with_continuation(
                    analysis_agent,
                    UserMsg(name="Reserve", content=service_info),
                    prefix="[Analysis] ",
                    on_event=event_callback,
                    label="Analysis",
                )
        except AgentMaxIterationsError:
            return "[Analysis] 超迭代，本轮无研判输出；请基于现有证据自行推进。"
        result = text or (
            "[Analysis] 未返回文本结果（含补轮）。"
            "可再次调用本工具重试；若再次为空请基于现有证据自行研判推进。"
        )
        # 研判入库：专家间委托的结论也进入证据链，避免 Reserve 失败后
        # Orchestrator 看不到研判而重派重复分析；入库失败不阻断返回。
        if mission is not None and text:
            try:
                mission.add_evidence(
                    analysis_agent.name, "analysis_report", text,
                    confidence=0.7,
                )
                if store is not None:
                    store.save(mission)
            except Exception:  # noqa: BLE001 - 入库仅为可观测性增强
                pass
        return result

    # 项目根仅用于读取 Skills 与 IDA 配置；所有 MCP/Shell 运行时文件都应
    # 写入本任务 WorkDir，绝不能写到 Lingshu 源码根目录。
    command_cwd = Path(command_workdir or artifact_root or project_dir).expanduser().resolve()
    command_cwd.mkdir(parents=True, exist_ok=True)
    primary = str((category_decision or {}).get("primary") or "reverse")
    skill_list = _build_skill_list(
        category_decision,
        project_dir,
        include_secondary=False,
        include_writeup=False,
        include_attack_chain=primary == "pwn",
    )
    ida_enabled_tools = tuple(dict.fromkeys([
        *_IDA_CORE_TOOLS,
        *_IDA_PROFILE_EXTRAS.get(primary, _IDA_PROFILE_EXTRAS["reverse"]),
    ]))

    ida_dir = _resolve_ida_dir()
    idalib_mcp = _resolve_idalib_mcp_command()

    ida_mcp = MCPClient(
        name="IDA_Tool",
        is_stateful=True,
        mcp_config=StdioMCPConfig(
            command=idalib_mcp,
            args=["--stdio"],
            cwd=command_cwd,
            env={**os.environ, "IDADIR": str(ida_dir)},
        ),
        enable_tools=list(ida_enabled_tools),
        execution_timeout=max(float(timeout), 120.0),
    )
    try:
        async with asyncio.timeout(30.0):
            await ida_mcp.connect()
        ida_tools = await ida_mcp.list_tools()
    except Exception as exc:
        await ida_mcp.close()
        raise RuntimeError(f"IDA MCP 连接失败: {exc}") from exc

    # AgentScope 默认要求逐次批准 MCP；这里只暴露只读分析和会话生命周期工具。
    for tool in ida_tools:
        tool.is_read_only = True

    idb_open_tool = next(
        tool for tool in ida_tools if tool.name.endswith("__idb_open")
    )
    exposed_ida_tools = [
        tool for tool in ida_tools if not tool.name.endswith("__idb_open")
    ]

    gdb_mcp: MCPClient | None = None
    gdb_tools: list = []
    gdb_create_session_tool = None
    gdb_load_core_tool = None
    exposed_gdb_tools: list = []
    gdb_mcp_command = _resolve_gdb_mcp_command() if enable_gdb else ""
    gdb_mcp_args = [
        "--transport", "stdio",
        "--exec-timeout", str(max(1, int(timeout))),
    ]
    if Path(gdb_mcp_command).name == "uvx":
        gdb_mcp_args = [
            "--offline",
            "--from", _GDB_MCP_SOURCE,
            "gdb-multi-mcp",
            *gdb_mcp_args,
        ]

    if enable_gdb:
        gdb_mcp = MCPClient(
            name="GDB_Tool",
            is_stateful=True,
            mcp_config=StdioMCPConfig(
                command=gdb_mcp_command,
                args=gdb_mcp_args,
                cwd=command_cwd,
                env={
                    **os.environ,
                    "FASTMCP_CHECK_FOR_UPDATES": "off",
                    "FASTMCP_SHOW_SERVER_BANNER": "false",
                },
            ),
            enable_tools=list(_GDB_CORE_TOOLS),
            execution_timeout=max(float(timeout), 120.0),
        )
        try:
            async with asyncio.timeout(45.0):
                await gdb_mcp.connect()
            gdb_tools = await gdb_mcp.list_tools()
        except Exception as exc:
            try:
                await gdb_mcp.close()
            except RuntimeError:
                pass
            await ida_mcp.close()
            raise RuntimeError(f"GDB MCP 连接失败: {exc}") from exc

    def _gdb_tool(short_name: str):
        tool = next(
            (
                candidate for candidate in gdb_tools
                if candidate.name.endswith(f"__{short_name}")
            ),
            None,
        )
        if tool is None:
            raise RuntimeError(f"GDB MCP 缺少必要工具: {short_name}")
        return tool

    if enable_gdb:
        gdb_create_session_tool = _gdb_tool("create_session")
        gdb_load_core_tool = _gdb_tool("load_core")
        exposed_gdb_tools = [
            tool for tool in gdb_tools
            if tool.name.rsplit("__", 1)[-1] not in _GDB_RESTRICTED_ENTRY_TOOLS
        ]
    # gdb-multi-mcp 未启用 --unsafe，且会话只能由下面经过授权路径校验的
    # 包装器创建。这里放行已建立会话上的 MCP 操作，避免 AgentScope 再触发
    # 一套与灵枢人工审批闸门不相通的 ASK 流程。
    for tool in exposed_gdb_tools:
        tool.is_read_only = True

    target_path = Path(target).expanduser().resolve()
    authorized_file_roots: list[Path] = []
    if target_path.exists():
        authorized_file_roots.append(
            target_path if target_path.is_dir() else target_path.parent,
        )
    if artifact_root is not None:
        authorized_file_roots.append(Path(artifact_root).expanduser().resolve())

    def _authorized_file(value: str, label: str) -> Path:
        source = Path(value).expanduser().resolve()
        if not source.is_file():
            raise FileNotFoundError(f"{label}不存在: {source}")
        if not any(source.is_relative_to(root) for root in authorized_file_roots):
            raise PermissionError(f"{label}不在本任务授权工作区内: {source}")
        return source

    def _tool_result_text(result) -> str:
        return "\n".join(
            str(getattr(block, "text", block))
            for block in result.content
        )

    async def gdb_create_session(
        program: str,
        args: list[str] | None = None,
        architecture: str | None = None,
    ) -> str:
        """为授权工作区内的本地二进制创建安全模式 GDB 会话。

        Args:
            program: 待调试二进制的绝对路径。
            args: 传给目标程序的参数列表。
            architecture: 可选 GDB 架构名，如 i386:x86-64。
        """
        if gdb_create_session_tool is None:
            return '{"error":"本轮未加载 GDB MCP；请改用静态分析路径"}'
        source = _authorized_file(program, "待调试文件")
        result = await gdb_create_session_tool.call(
            program=str(source),
            args=args,
            architecture=architecture,
            cwd=str(source.parent),
        )
        return _tool_result_text(result)

    async def gdb_load_core(executable: str, core: str) -> str:
        """加载授权工作区内的二进制和核心转储进行只读事后分析。

        Args:
            executable: 与核心转储匹配的二进制绝对路径。
            core: 核心转储文件绝对路径。
        """
        if gdb_load_core_tool is None:
            return '{"error":"本轮未加载 GDB MCP；请改用静态分析路径"}'
        executable_path = _authorized_file(executable, "可执行文件")
        core_path = _authorized_file(core, "核心转储")
        result = await gdb_load_core_tool.call(
            executable=str(executable_path),
            core=str(core_path),
        )
        return _tool_result_text(result)

    async def ida_open_binary(input_path: str) -> str:
        """生成并打开 IDA 数据库，返回包含 database 会话 ID 的 JSON。

        Args:
            input_path: 本任务工作区内待分析二进制的绝对路径。
        """
        try:
            source = _authorized_file(input_path, "待分析文件")
        except (FileNotFoundError, PermissionError) as exc:
            return f'{{"error":"{exc}"}}'

        database_path = source
        if source.suffix.lower() not in {".i64", ".idb"}:
            stat = source.stat()
            cache_key = hashlib.sha256(
                f"{source}:{stat.st_size}:{stat.st_mtime_ns}".encode(),
            ).hexdigest()[:16]
            # IDA 批处理生成的 i64 是任务工件，按会话归档。legacy 模式下
            # command_cwd 已是 WorkDir，v2 模式则是会话独立 WorkDir。
            cache_dir = command_cwd / "artifacts" / "reserve" / "ida_databases"
            cache_dir.mkdir(parents=True, exist_ok=True)
            database_path = cache_dir / f"{source.stem}-{cache_key}.i64"
            if not database_path.is_file():
                process = await asyncio.create_subprocess_exec(
                    str(ida_dir / "idat"),
                    "-A",
                    "-B",
                    f"-o{database_path}",
                    str(source),
                    cwd=str(cache_dir),
                    env={**os.environ, "IDADIR": str(ida_dir)},
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                try:
                    _, stderr = await asyncio.wait_for(
                        process.communicate(),
                        timeout=max(float(timeout), 120.0),
                    )
                except asyncio.TimeoutError:
                    process.kill()
                    await process.wait()
                    return '{"error":"IDA 数据库生成超时"}'
                if process.returncode != 0 or not database_path.is_file():
                    error = stderr.decode("utf-8", errors="replace")[-1000:]
                    return f'{{"error":"IDA 数据库生成失败: {error}"}}'

        result = await idb_open_tool.call(
            input_path=str(database_path),
            mode="force_headless",
            run_auto_analysis=True,
            build_caches=True,
            init_hexrays=True,
        )
        return "\n".join(
            str(getattr(block, "text", block))
            for block in result.content
        )

    tools = [
            AllowedFunctionTool(analysis, is_read_only=True),
            create_intelpwn_tool(timeout),
            create_scoped_shell_tool(target, command_cwd, timeout, registry=scope_registry, role="reserve", artifact_root=artifact_root, judge=judge),
            AllowedFunctionTool(ida_open_binary, is_read_only=True),
            *exposed_ida_tools,
            *exposed_gdb_tools,
            *create_tool_catalog_tools(
                "reserve", categories={"reverse", "mobile", "forensics"},
            ),
        ]
    if enable_gdb:
        tools.extend([
            AllowedFunctionTool(gdb_create_session, is_read_only=False),
            AllowedFunctionTool(gdb_load_core, is_read_only=True),
        ])
    if vision_model is not None and vision_roots:
        tools.append(create_vision_analysis_tool(vision_model, vision_roots))
    skill_groups = []
    if skill_list:
        skill_groups.append(ToolGroup(
            name="task_skills",
            description=(
                "当前二进制题型的按需逆向方法库；仅在需要具体方法或检查清单时激活，"
                "不用于基础 IDA/GDB 调用。"
            ),
            skills_or_loaders=skill_list,
        ))
    toolkit = StrictJSONToolkit(tools=tools, tool_groups=skill_groups)
    agent = Agent(
        name=REVERSE_EXPERT,
        system_prompt=append_capability_summary(
            RESERVE_SYS_PROMPT,
            "reserve",
            categories={"reverse", "mobile", "forensics"},
        ),
        model=model,
        toolkit=toolkit,
        react_config=ReActConfig(max_iters=max_iters, interruption_raise_cancelled_error=True),
        offloader=offloader,
        context_config=context_config,
        state=state,
    )
    agent._ida_mcp_client = ida_mcp
    agent._gdb_mcp_client = gdb_mcp
    return agent


async def close_reverse_agent(agent: Agent | None) -> None:
    """关闭任务持有的 IDA 与 GDB MCP 进程。"""
    if agent is None:
        return
    if hasattr(agent, "get_if_loaded"):
        agent = agent.get_if_loaded()
        if agent is None:
            return
    for attr in ("_gdb_mcp_client", "_ida_mcp_client"):
        client = getattr(agent, attr, None)
        if client is not None:
            try:
                await client.close()
            except RuntimeError:
                pass
