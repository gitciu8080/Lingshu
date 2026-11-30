"""Hunt：威胁狩猎 / 日志与流量检索专家（蓝队，只读）。

定位：IR 里"看"的那一半。它不执行处置、不改任何文件，只在已授权工作区里
检索证据——日志、PCAP、进程/网络快照、样本。真正动手的是 contain 通道。

工具面刻意做窄：只读 scoped_shell（白名单命令）+ 工作区 read/glob/grep +
取证类能力目录。没有写操作、没有网络工具、没有 MCP 攻击面——它拿不到能做
破坏的东西，所以不需要额外的审批闸门。
"""
from __future__ import annotations

from typing import Any

from agentscope.agent import Agent, ReActConfig
from agentscope.message import UserMsg  # noqa: F401 - 供调用方构造消息

from agent.context import build_agent_context_config
from agent.prompt_loader import load_prompt
from Tools.tool_catalog import create_tool_catalog_tools
from Tools.tooling import (
    AllowedFunctionTool,
    StrictJSONToolkit,
    create_scoped_shell_tool,
)
from Tools.workspace_tools import create_workspace_tools

HUNT_EXPERT = "Hunt - 威胁狩猎分析师"


def create_hunt_agent(
    model: Any,
    *,
    workdir: str,
    timeout: int,
    scope_registry: Any = None,
    artifact_root: Any = None,
    offloader: Any = None,
    context_config: Any = None,
    state: Any = None,
    workspace_root: str | None = None,
    max_iters: int = 12,
    judge: Any = None,
) -> Agent:
    """装配只读检索专家。

    Args:
        workdir: 执行目录（会话工作区/证据目录）。
        scope_registry: 传给只读 shell 做范围校验；只读白名单本身不含出网工具。
        workspace_root: 非空时挂载 workspace_read/glob/grep（按相对路径读回全文）。
    """
    from pathlib import Path as _Path

    root = _Path(workspace_root or workdir)

    async def build_timeline(
        paths: str = "", pattern: str = "", since: str = "", until: str = "",
    ) -> str:
        """把多份日志/证据归一成按时间排序的事件流（跨文件可靠排序）。

        Args:
            paths: 逗号分隔的相对路径（文件或目录，相对工作区）
            pattern: 只保留包含该子串的行（不区分大小写）
            since: 起始时间（ISO，如 2026-11-28 10:00:00）
            until: 结束时间（ISO）
        """
        from Tools.LogTimeline import TimelineError, build_timeline as _build

        items = [part.strip() for part in str(paths or "").split(",") if part.strip()]
        try:
            result = _build(
                items, root=root, pattern=pattern, since=since, until=until,
            )
        except TimelineError as exc:
            return f"[时间线构建失败] {exc}"
        if not result["events"]:
            return (
                f"无带时间戳的行（扫描 {len(result['files'])} 个文件）。"
                "确认日志里有 ISO/syslog/auditd 形态的时间戳，或放宽 pattern。"
            )
        lines = [
            f"[时间线] 返回 {result['returned']}/{result['total']} 条，"
            f"来源 {len(result['files'])} 个文件",
        ]
        for event in result["events"][:200]:
            lines.append(
                f"{event['time']}  [{event['source']}:{event['line']}]  {event['text'][:200]}"
            )
        if result["truncated"]:
            lines.append("…（已截断：收窄 since/until 或加 pattern）")
        return "\n".join(lines)

    tools: list[AllowedFunctionTool] = [
        AllowedFunctionTool(build_timeline, is_read_only=True),
        create_scoped_shell_tool(
            workdir,
            workdir,
            timeout,
            registry=scope_registry,
            role="hunt",
            artifact_root=artifact_root,
            read_only=True,
            judge=judge,
        ),
        *create_tool_catalog_tools("triage", categories={"forensics"}),
    ]
    if workspace_root:
        tools.extend(create_workspace_tools(workspace_root))

    prompt = load_prompt("HUNT")
    agent = Agent(
        name=HUNT_EXPERT,
        system_prompt=prompt,
        model=model,
        toolkit=StrictJSONToolkit(tools=tools),
        react_config=ReActConfig(
            max_iters=max_iters, interruption_raise_cancelled_error=True,
        ),
        offloader=offloader,
        context_config=context_config or build_agent_context_config(),
        state=state,
    )
    return agent
