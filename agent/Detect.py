"""Detect：检测工程师（蓝队）——写规则、自己验证，闭环在本地证据上。

它比 Hunt 多一件事：产出可复用的 YARA 规则。写权限被锁死在
``<工作区>/rules/*.yar``（见 Tools/Yara.write_rule），写完立刻用
``yara_scan`` 对已知样本自验——扫不中就是规则不合格，不是证据不合格。

没有网络工具、没有处置能力：detect 只描述"该检测什么"，动手是 contain 的事。
"""
from __future__ import annotations

from typing import Any

from agentscope.agent import Agent, ReActConfig

from agent.context import build_agent_context_config
from agent.prompt_loader import load_prompt
from Tools import Yara as YaraTools
from Tools.tool_catalog import create_tool_catalog_tools
from Tools.tooling import (
    AllowedFunctionTool,
    StrictJSONToolkit,
    create_scoped_shell_tool,
)
from Tools.workspace_tools import create_workspace_tools

DETECT_EXPERT = "Detect - 检测工程师"


def create_detect_agent(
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
    """装配检测工程师。

    Args:
        workspace_root: 规则目录与扫描兜底的根目录；为空时退回 workdir。
    """
    from pathlib import Path

    root = Path(workspace_root or workdir)

    async def write_rule(name: str, content: str) -> str:
        """把一条 YARA 规则写入工作区 rules/ 目录（唯一写权限）。

        Args:
            name: 规则名（字母数字/下划线/点/连字符）
            content: 规则全文，必须包含 rule 定义
        """
        try:
            saved = YaraTools.write_rule(root, name, content)
        except YaraTools.YaraError as exc:
            return f"[写规则被拒] {exc}"
        return (
            f"[规则已保存] {saved['name']} → {saved['path']}（{saved['chars']} 字符）\n"
            "下一步请用 yara_scan 对已知样本自验：扫不中就改规则。"
        )

    async def list_rules() -> str:
        """列出工作区里已有的规则文件。"""
        items = YaraTools.list_rules(root)
        if not items:
            return "暂无规则文件。"
        return "\n".join(f"- {item['name']}（{item['chars']} 字节）" for item in items)

    async def yara_scan(rules: str, target: str) -> str:
        """用规则扫描样本/证据文件，返回命中规则与命中片段。

        Args:
            rules: 规则名或相对 rules/ 的路径
            target: 待扫描文件（相对工作区）
        """
        rules_path = rules if "/" in rules or rules.endswith(".yar") else f"rules/{rules}.yar"
        try:
            result = await YaraTools.scan(rules_path, target, root=root, timeout=timeout)
        except YaraTools.YaraError as exc:
            return f"[扫描被拒] {exc}"
        if not result.get("available"):
            return f"[扫描不可用] {result.get('message')}"
        matches = result.get("matches") or []
        if not matches:
            return (
                f"[无命中] {target} 未命中 {result['rules']}。"
                "规则可能过窄或样本不对——先确认样本确实含目标特征。"
            )
        lines = [f"[命中 {len(matches)} 条] {target}"]
        for item in matches[:20]:
            lines.append(f"- {item['rule']} {item['tags'] or ''} @ {item['target']}")
            for snippet in item["strings"][:5]:
                lines.append(f"    {snippet}")
        return "\n".join(lines)

    tools: list[AllowedFunctionTool] = [
        AllowedFunctionTool(write_rule, is_concurrency_safe=False),
        AllowedFunctionTool(list_rules, is_read_only=True),
        AllowedFunctionTool(yara_scan, is_concurrency_safe=False),
        create_scoped_shell_tool(
            workdir,
            workdir,
            timeout,
            registry=scope_registry,
            role="detect",
            artifact_root=artifact_root,
            read_only=True,
            judge=judge,
        ),
        *create_tool_catalog_tools("triage", categories={"forensics"}),
    ]
    if workspace_root:
        tools.extend(create_workspace_tools(workspace_root))

    agent = Agent(
        name=DETECT_EXPERT,
        system_prompt=load_prompt("DETECT"),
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
