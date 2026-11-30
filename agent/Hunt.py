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


def build_hunt_prompt(*, read_only: bool, target: str | None, workdir: str) -> str:
    """Hunt 系统提示词：静态模板 + 按模式追加的边界说明。

    `read_only=False`（应急响应）时追加远程取证段——本机只读白名单覆盖不到
    「登录目标主机查进程/网络/日志」，但范围校验与灰区裁决仍然生效。
    """
    prompt = load_prompt("HUNT")
    if not read_only:
        prompt += (
            "\n\n## 应急响应远程取证模式（本次任务已启用）\n"
            f"- 授权目标：{target or workdir}\n"
            "- 允许通过 `ssh` / `sshpass` / `scp` 登录**该授权目标**执行只读取证命令"
            "（进程、网络连接、文件清单、日志、计划任务），这是 IR 场景的核心取证手段。\n"
            "- 所有网络命令必须显式包含授权目标 IP，否则会被范围校验拒绝；"
            "不要尝试访问授权目标之外的任何主机。\n"
            "- 仍然禁止：修改目标机配置/删除文件/安装软件/持久化/把数据外传到第三方；"
            "灰区裁决层会拒绝这类命令。取证产出优先落到工作目录，报告里写清命令与原始输出。\n"
        )
    return prompt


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
    target: str | None = None,
    read_only: bool = True,
) -> Agent:
    """装配威胁狩猎专家。

    Args:
        workdir: 执行目录（会话工作区/证据目录）。
        scope_registry: 传给 shell 做范围校验（网络命令必须命中授权目标）。
        workspace_root: 非空时挂载 workspace_read/glob/grep（按相对路径读回全文）。
        target: 任务授权目标。**必须传任务目标本身，不能传 workdir**——此前误传
            workdir 会让 `ssh/scp` 类命令被判"未包含授权目标"，Hunt 因此完全无法
            在目标主机上取证。
        read_only: True 时 shell 只放行本地查验白名单（默认）；应急响应（IR）
            需要登录目标主机做远程取证，由调用方传 False（仍受范围校验 + 灰区裁决）。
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
            # 第一个参数是**范围校验目标**，必须是任务目标；第二个才是 cwd
            str(target or workdir),
            workdir,
            timeout,
            registry=scope_registry,
            role="hunt",
            artifact_root=artifact_root,
            read_only=read_only,
            judge=judge,
        ),
        *create_tool_catalog_tools("triage", categories={"forensics"}),
    ]
    if workspace_root:
        tools.extend(create_workspace_tools(workspace_root))

    prompt = build_hunt_prompt(
        read_only=read_only, target=target, workdir=workdir,
    )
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
