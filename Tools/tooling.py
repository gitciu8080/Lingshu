"""AgentScope 2.0 工具适配与目标范围约束。"""
from __future__ import annotations

import asyncio
import difflib
import hashlib
import ipaddress
import itertools
import json
import os
import re
import signal
import shlex
from collections.abc import Callable, Iterable
from contextvars import ContextVar, Token
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TYPE_CHECKING

from jsonschema import Draft202012Validator

from agentscope.agent import Agent

if TYPE_CHECKING:
    from Tools.ScopeRegistry import ScopeRegistry
from agentscope.event import (
    TextBlockDeltaEvent,
    TextBlockEndEvent,
    TextBlockStartEvent,
    ThinkingBlockDeltaEvent,
    ThinkingBlockEndEvent,
    ThinkingBlockStartEvent,
    ToolCallStartEvent,
    ToolCallDeltaEvent,
    ToolCallEndEvent,
    ToolResultDataDeltaEvent,
    ToolResultEndEvent,
    ToolResultStartEvent,
    ToolResultTextDeltaEvent,
)
from agentscope.message import Msg, TextBlock, ToolCallBlock, ToolResultState
from agentscope.permission import PermissionBehavior, PermissionDecision
from agentscope.types import ReplyFinishedReason
from agentscope.tool import FunctionTool, Toolkit, ToolChunk, ToolResponse
from agentscope.state import AgentState


class AgentMaxIterationsError(RuntimeError):
    """Agent 触发 ReAct 超迭代（ReplyFinishedReason.EXCEED_MAX_ITERS）异常。

    由 stream_agent_reply 在检测到最终消息 finished_reason 为
    EXCEED_MAX_ITERS 时抛出，供调用方将"超迭代"收敛为可恢复事件，
    而不是把 AgentScope 的固定文本当正常结果。
    """


class LazyAgent:
    """首次收到 reply 时才构造真实 Agent 的异步惰性句柄。

    Orchestrator 仍只看到原来的 Agent 协议（name/reply_stream），因此无需改变
    调度工具或状态机。初始化使用锁保证并发工具路径最多创建一次实例。
    """

    def __init__(self, name: str, factory: Callable[[], Any]) -> None:
        self.name = name
        self._factory = factory
        self._agent: Agent | None = None
        self._lock = asyncio.Lock()

    @property
    def loaded(self) -> bool:
        return self._agent is not None

    def get_if_loaded(self) -> Agent | None:
        return self._agent

    # ── 透传内层 Agent 的运行时配置 ──
    # 补轮逻辑（run_expert_reply_with_continuation）会把 max_iters 临时压到 3，
    # 并从 agent.state.context 里提取残段；此前 LazyAgent 不代理这两个属性，
    # 导致标准模式下补轮拿到的仍是完整预算（最坏 12+12+12 轮）。
    # 这里在未物化时返回 None（等价于"没有"），物化后透传真实对象。
    @property
    def react_config(self):
        agent = self._agent
        return getattr(agent, "react_config", None) if agent is not None else None

    @property
    def state(self):
        agent = self._agent
        return getattr(agent, "state", None) if agent is not None else None

    async def reset(self, *, name: str | None = None) -> Agent | None:
        """丢弃已缓存的 Agent，使下次 reply 按最新任务状态重建。

        仅由 Orchestrator 在一次工具调用已经结束后使用，避免题型重分类后
        继续复用旧题型的 Skill、工具目录和专家身份。
        """
        async with self._lock:
            previous = self._agent
            self._agent = None
            if name:
                self.name = name
            return previous

    async def get(self) -> Agent:
        if self._agent is not None:
            return self._agent
        async with self._lock:
            if self._agent is None:
                created = self._factory()
                if hasattr(created, "__await__"):
                    created = await created
                if not isinstance(created, Agent):
                    raise TypeError(f"LazyAgent factory 未返回 Agent: {type(created)!r}")
                self._agent = created
        return self._agent

    async def reply_stream(self, *args: Any, **kwargs: Any):
        agent = await self.get()
        async for item in agent.reply_stream(*args, **kwargs):
            yield item


class ToolJSONValidationError(RuntimeError):
    """模型连续两次返回损坏或不符合 schema 的工具参数。"""


_TOOL_JSON_FAILURE_HANDLER: ContextVar[
    Callable[[dict[str, Any]], None] | None
] = ContextVar("lingshu_tool_json_failure_handler", default=None)

_ACTION_LIFECYCLE_HANDLER: ContextVar[
    Callable[[str, dict[str, Any]], dict[str, Any]] | None
] = ContextVar("lingshu_action_lifecycle_handler", default=None)


def bind_tool_json_failure_handler(
    handler: Callable[[dict[str, Any]], None],
) -> Token:
    """绑定当前任务的工具 JSON 失败审计处理器。"""
    return _TOOL_JSON_FAILURE_HANDLER.set(handler)


def reset_tool_json_failure_handler(token: Token) -> None:
    _TOOL_JSON_FAILURE_HANDLER.reset(token)


def bind_action_lifecycle_handler(
    handler: Callable[[str, dict[str, Any]], dict[str, Any]],
) -> Token:
    """绑定统一工具/MCP 的 action 去重与结果闭环处理器。"""
    return _ACTION_LIFECYCLE_HANDLER.set(handler)


def reset_action_lifecycle_handler(token: Token) -> None:
    _ACTION_LIFECYCLE_HANDLER.reset(token)


# 技能索引瘦身模板：框架默认模板（agentscope/tool/_toolkit.py
# DEFAULT_SKILL_INSTRUCTION）逐字注入 description，ctf 类技能描述偏长时
# 索引体积可观；这里保持结构不变，仅对超长描述截断（目录保留，模型经
# Skill 工具仍可读到完整正文）。
_SKILL_DESC_LIMIT = 240
SKILL_INSTRUCTION_TEMPLATE = (
    """<agent-skills>
Skills are a collection of instructions, scripts, and resources to extend your capabilities.

**IMPORTANT**: Skills are NOT tools, and you cannot call a skill directly. To use a skill, you MUST use the `{{ skill_viewer }}` tool to read the skill's full instructions, and then follow those instructions to use the tools and resources provided by the skill.

# Available Skills:{% for skill in skills %}
<skill>
<name>{{ skill.name }}</name>
<description>{{ skill.description[:"""
    + str(_SKILL_DESC_LIMIT)
    + """] }}{% if skill.description|length > """
    + str(_SKILL_DESC_LIMIT)
    + """ %}…{% endif %}</description>
<dir>{{ skill.dir }}</dir>
</skill>{% endfor %}
</agent-skills>
"""
)


class StrictJSONToolkit(Toolkit):
    """在 AgentScope 的宽松 JSON 修复器之前执行严格工具参数闸门。

    第一次格式/schema 失败仅向模型返回一条短纠错提示；连续第二次失败
    记录审计证据并抛出异常，使任务进入安全收尾。损坏参数永远不会传给工具。
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("skill_instruction_template", SKILL_INSTRUCTION_TEMPLATE)
        super().__init__(*args, **kwargs)
        self._consecutive_json_failures = 0

    async def call_tool(
        self,
        tool_call: ToolCallBlock,
        state: AgentState,
    ):
        validation_error: Exception | None = None
        parsed: dict[str, Any] = {}
        try:
            def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
                result: dict[str, Any] = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError(f"JSON 包含重复字段: {key}")
                    result[key] = value
                return result

            def _reject_non_finite(value: str) -> None:
                raise ValueError(f"JSON 包含非标准数值: {value}")

            parsed = json.loads(
                tool_call.input,
                object_pairs_hook=_strict_object,
                parse_constant=_reject_non_finite,
            )
            if not isinstance(parsed, dict):
                raise ValueError("工具参数顶层必须是 JSON object")
            available = await self._get_available_tools(
                state.tool_context.activated_groups,
            )
            registered = available.get(tool_call.name)
            if registered is not None and registered.tool.input_schema is not None:
                Draft202012Validator(
                    registered.tool.input_schema,
                ).validate(parsed)
        except Exception as exc:  # JSONDecodeError + schema ValidationError
            validation_error = exc

        if validation_error is None:
            self._consecutive_json_failures = 0
            lifecycle_handler = _ACTION_LIFECYCLE_HANDLER.get()
            lifecycle: dict[str, Any] = {}
            if lifecycle_handler is not None:
                lifecycle = lifecycle_handler(
                    "before", {"tool_name": tool_call.name, "parameters": parsed},
                ) or {}
                decision = lifecycle.get("decision", "execute")
                if decision in {"cached", "blocked"}:
                    message = str(lifecycle.get("message") or "工具调用已被执行闭环拦截")
                    response = ToolResponse(id=tool_call.id)
                    chunk = ToolChunk(
                        content=[TextBlock(text=message)],
                        state=(
                            ToolResultState.SUCCESS
                            if decision == "cached" else ToolResultState.ERROR
                        ),
                    )
                    yield chunk
                    yield response.append_chunk(chunk)
                    return

            result_parts: list[str] = []
            tool_error = False
            try:
                async for chunk in super().call_tool(tool_call, state):
                    chunk_state = getattr(chunk, "state", None)
                    if chunk_state == ToolResultState.ERROR:
                        tool_error = True
                    # AgentScope 随后还会产出包含累计内容的 ToolResponse；只从
                    # 增量 ToolChunk 收集，避免结果在 Action/缓存中重复一遍。
                    if isinstance(chunk, ToolChunk):
                        for block in getattr(chunk, "content", None) or []:
                            text_value = getattr(block, "text", None)
                            if text_value and sum(map(len, result_parts)) < 8000:
                                result_parts.append(str(text_value))
                    yield chunk
            except asyncio.CancelledError:
                if lifecycle_handler is not None and lifecycle.get("action_id"):
                    lifecycle_handler("after", {
                        "action_id": lifecycle["action_id"],
                        "result": "工具调用被用户指令或停止请求中断",
                        "cancelled": True,
                    })
                raise
            except BaseException as exc:
                if lifecycle_handler is not None and lifecycle.get("action_id"):
                    lifecycle_handler("after", {
                        "action_id": lifecycle["action_id"],
                        "result": f"{type(exc).__name__}: {exc}",
                        "raised": True, "tool_error": True,
                    })
                raise
            else:
                if lifecycle_handler is not None and lifecycle.get("action_id"):
                    lifecycle_handler("after", {
                        "action_id": lifecycle["action_id"],
                        "result": "".join(result_parts)[:8000],
                        "raised": False, "tool_error": tool_error,
                    })
            return

        self._consecutive_json_failures += 1
        raw = tool_call.input or ""
        evidence = {
            "tool_name": tool_call.name,
            "tool_call_id": tool_call.id,
            "attempt": self._consecutive_json_failures,
            "error": str(validation_error),
            "arguments_sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
            "arguments_preview": raw[:500],
        }
        if self._consecutive_json_failures >= 2:
            handler = _TOOL_JSON_FAILURE_HANDLER.get()
            if handler is not None:
                handler(evidence)
            raise ToolJSONValidationError(
                f"工具 {tool_call.name} 的 JSON 参数连续两次校验失败，已阻止执行并安全终止",
            ) from validation_error

        prompt = (
            "ToolJSONValidationError: 参数必须是严格 JSON 对象并符合工具 schema；"
            "只允许再重试一次，请仅重新调用工具。"
        )
        response = ToolResponse(id=tool_call.id)
        chunk = ToolChunk(
            content=[TextBlock(text=prompt)],
            state=ToolResultState.ERROR,
        )
        yield chunk
        yield response.append_chunk(chunk)


class ProcessTracker:
    """跟踪单次任务启动的进程组，并在任务结束时统一清理。"""

    def __init__(self) -> None:
        self._pgids: set[int] = set()

    def register(self, pgid: int) -> None:
        self._pgids.add(pgid)

    @staticmethod
    def _signal_group(pgid: int, sig: signal.Signals) -> None:
        try:
            os.killpg(pgid, sig)
        except ProcessLookupError:
            pass

    async def terminate_group(self, pgid: int) -> None:
        self._signal_group(pgid, signal.SIGTERM)
        await asyncio.sleep(0.1)
        self._signal_group(pgid, signal.SIGKILL)
        self._pgids.discard(pgid)

    async def terminate_all(self) -> None:
        pgids = tuple(self._pgids)
        for pgid in pgids:
            self._signal_group(pgid, signal.SIGTERM)
        if pgids:
            await asyncio.sleep(0.2)
        for pgid in pgids:
            self._signal_group(pgid, signal.SIGKILL)
        self._pgids.clear()


_PROCESS_TRACKER: ContextVar[ProcessTracker | None] = ContextVar(
    "lingshu_process_tracker",
    default=None,
)


def bind_process_tracker() -> tuple[ProcessTracker, Token]:
    """为当前异步任务绑定一个进程跟踪器。"""
    tracker = ProcessTracker()
    return tracker, _PROCESS_TRACKER.set(tracker)


def reset_process_tracker(token: Token) -> None:
    _PROCESS_TRACKER.reset(token)


_AGENT_TASKS: ContextVar[set[asyncio.Task[Any]] | None] = ContextVar(
    "lingshu_agent_tasks",
    default=None,
)


def bind_agent_tasks(tasks: set[asyncio.Task[Any]]) -> Token:
    """绑定当前会话的 Agent reply task 注册表。"""
    return _AGENT_TASKS.set(tasks)


def reset_agent_tasks(token: Token) -> None:
    _AGENT_TASKS.reset(token)


_EXPERT_ROSTER: ContextVar[set[str] | None] = ContextVar(
    "lingshu_expert_roster",
    default=None,
)


def bind_expert_roster() -> Token:
    """Bind an empty expert roster to the current mission."""
    return _EXPERT_ROSTER.set(set())


def reset_expert_roster(token: Token) -> None:
    _EXPERT_ROSTER.reset(token)


def interrupt_agent_tasks(tasks: set[asyncio.Task[Any]]) -> int:
    """向最外层 AgentScope 调用发出中断信号，绝不等待清理完成。

    对正在运行的 ``Agent.reply_stream``，官方方式是取消承载它的
    ``asyncio.Task``。嵌套 Agent 调用形成父子任务链时，只取消最外层任务，
    让取消信号沿 await 链自然传播；同时取消父、子 reply 会二次打断
    AgentScope 的未完成工具清理，使下一轮回复错误地变成空消息。

    HTTP 插话请求仍会在发出信号后立即返回。旧任务若没有父链元数据，则采用
    原有的全部取消策略，保证热更新/兼容调用不会失去中断能力。
    """
    active = tuple(task for task in tasks if not task.done())
    active_set = set(active)
    roots = tuple(
        task
        for task in active
        if getattr(task, "_lingshu_parent_agent_task", None) not in active_set
    )
    targets = roots or active
    for task in targets:
        task.cancel()
    return len(targets)


async def cancel_agent_tasks(tasks: set[asyncio.Task[Any]]) -> None:
    """中断并等待 Agent reply task 清理；仅用于任务终止/资源回收。"""
    active = tuple(task for task in tasks if not task.done())
    # 任务终止与运行时插话不同：此处不会再恢复 Agent，可以取消全部层级，
    # 确保失去父 await 链的孤立工具任务也被回收。
    for task in active:
        task.cancel()
    if active:
        try:
            await asyncio.wait_for(
                asyncio.gather(*active, return_exceptions=True),
                timeout=10,
            )
        except asyncio.TimeoutError:
            pass  # 强制推进，task 的 finally 会自行完成清理


async def run_interruptible_agent_reply(
    agent: Agent,
    inputs: Msg | list[Msg] | None = None,
    prefix: str = "",
    on_event: Callable[..., None] | None = None,
) -> Msg:
    """在独立任务中运行 Agent 回复，确保嵌套 Agent 可以被会话中断。

    Orchestrator 的 ``dispatch_attack`` 等函数会作为 AgentScope 的工具协程
    执行。仅取消其内部的 ``reply_stream`` task 时，部分 AgentScope 版本会
    继续等待尚未退出的工具协程，导致用户新情报无法及时生效。这里额外登记
    包住整个子 Agent 调用的 task；取消时可直接打断工具协程，并让
    ``CancelledError`` 回传到 Orchestrator 主循环。
    """
    agent_tasks = _AGENT_TASKS.get()
    parent_task = asyncio.current_task()
    task = asyncio.create_task(
        stream_agent_reply(agent, inputs, prefix, on_event),
        name=f"agent-call:{getattr(agent, 'name', 'unknown')}",
    )
    # 记录嵌套关系，供 interrupt_agent_tasks 只中断最外层调用。父任务只有
    # 同属本会话注册表时才参与层级判断，run_mission/API 自身不纳入其中。
    task._lingshu_parent_agent_task = (
        parent_task if agent_tasks is not None and parent_task in agent_tasks else None
    )
    if agent_tasks is not None:
        agent_tasks.add(task)
    try:
        return await task
    finally:
        if agent_tasks is not None:
            agent_tasks.discard(task)


def _extract_last_substantive_assistant_text(agent: Any) -> str:
    """从专家上下文回溯最后一条有实质内容的 assistant 消息文本。

    部分模型在长 ReAct 循环尾部输出残缺回复（最终消息为空），但截断前的
    报告残段通常仍在上下文里。getter 异常安全：残缺消息对象不允许拖垮恢复。
    """
    context = getattr(getattr(agent, "state", None), "context", None) or []
    for msg in reversed(context):
        if str(getattr(msg, "role", "")) != "assistant":
            continue
        getter = getattr(msg, "get_text_content", None)
        if not callable(getter):
            continue
        try:
            text = (getter() or "").strip()
        except Exception:  # noqa: BLE001
            continue
        if text:
            return text
    return ""


def reset_expert_context(agent: Agent) -> bool:
    """清空专家 Agent 的压缩摘要与对话上下文（自愈用）。

    专家按"每次派遣独立简报"设计（target_info + 差量 Facts 显式传入），
    上下文重置不丢失任务知识——全部事实在 MissionState 中持久保存。
    直接写 state.summary/state.context 与框架压缩实现使用相同的字段赋值。

    接受 LazyAgent 句柄：未物化时没有上下文可重置，直接返回 True（下次物化
    本来就从空上下文开始）；已物化时对真实 Agent 操作。标准模式传的是
    LazyAgent，此前这里 getattr(state) 取不到而静默返回 False，调用方却照样
    置 attack_context_reset=True——自愈名义上生效、实际没清。
    """
    resolve = getattr(agent, "get_if_loaded", None)
    if callable(resolve):
        try:
            inner = resolve()
        except Exception:  # noqa: BLE001
            return False
        if inner is None:
            return True
        agent = inner
    try:
        state = getattr(agent, "state", None)
    except Exception:  # noqa: BLE001 - 只读型/特殊 Agent 不强制重置
        return False
    if state is None:
        return False
    try:
        state.summary = ""
        state.context = []
        return True
    except Exception:  # noqa: BLE001 - 只读型/特殊 Agent 不强制重置
        return False


# 专家撞 max_iters 后的续跑阶段预算。
# 原实现只给一轮 3 轮的"收口轮"（禁工具、只写报告）——这对分析类专家够用，
# 但对"活干到一半"的逆向/攻击专家等于强行中断：8734a1cf（pwdFree 堆题）
# 里 reverse 连续派了 3 次，每次都在写 exploit 中途被截断，指挥官只能重派，
# 上下文重建的成本远高于多给几轮。两段式：先给一轮**继续干活**的预算
# （有工具），撞线后再给一轮**收口**预算（禁工具）。
_EXPERT_CONTINUE_ITERS = 12
_EXPERT_WRAPUP_ITERS = 4


async def run_expert_reply_with_continuation(
    agent: Agent,
    inputs: Msg | list[Msg] | None = None,
    prefix: str = "",
    on_event: Callable[..., None] | None = None,
    label: str = "",
) -> str:
    """带补轮续跑的专家回复：空回复/超迭代不直接失败，先给新预算。

    背景（c5ca9b2b 复盘）：Reserve 两次 max_iters 空手而归、一次空回复被
    当作伪证据。每次 ``run_interruptible_agent_reply`` 都是一次独立 reply，
    天然获得全新迭代预算——超迭代时补发一轮"立即输出结论"指令，专家通常
    能基于已完成的分析产出报告。

    行为：
    - AgentMaxIterationsError：**两段式**补轮——
      ① 继续轮（``_EXPERT_CONTINUE_ITERS`` 轮，允许用工具）：提示"接着上次
         进度做完，不要从头重来"，适合活干到一半的逆向/攻击专家；
      ② 收口轮（``_EXPERT_WRAPUP_ITERS`` 轮，禁止工具）：只输出最终报告。
      继续轮能收口就直接返回；两段都撞线才向上抛，调用方 except 语义不变。
    - 空文本：先从 ``agent.state.context`` 兜底提取截断前的报告残段；
      取不到再补一轮收口；仍为空返回空串（调用方不得把占位串当证据入库）；
    - CancelledError/其他异常直接透传，不吞 steering 与停止请求。

    Returns:
        专家最终文本（已 strip）。上下文兜底提取的文本以固定说明开头标注来源。
    """
    name = label or getattr(agent, "name", "expert")

    def _msg(text: str) -> Msg:
        return Msg(name="system", role="user", content=[{"type": "text", "text": text}])

    def _budget(limit: int) -> tuple[int | None, bool]:
        """临时设定迭代预算，返回 (原值, 是否已改)。"""
        original = getattr(getattr(agent, "react_config", None), "max_iters", None)
        changed = False
        if isinstance(original, int) and original != limit:
            try:
                agent.react_config.max_iters = limit
                changed = True
            except Exception:  # noqa: BLE001 - 只读型/特殊 Agent 不强制收紧
                changed = False
        return original, changed

    def _restore(original: int | None, changed: bool) -> None:
        if changed and original is not None:
            try:
                agent.react_config.max_iters = original
            except Exception:  # noqa: BLE001
                pass

    # ── 第一轮 ──
    try:
        result = await run_interruptible_agent_reply(agent, inputs, prefix, on_event)
    except AgentMaxIterationsError as exc:
        # ① 继续轮：允许用工具，接着做没做完的活
        original, changed = _budget(_EXPERT_CONTINUE_ITERS)
        try:
            try:
                result = await run_interruptible_agent_reply(
                    agent,
                    _msg(
                        f"[系统] 你已达到本轮最大推理迭代次数（{exc}）。"
                        "这不是收尾——接着上次的进度继续把任务做完：不要从头重来，"
                        "不要重复已经验证过的步骤，直接用工具推进剩余工作，"
                        "完成后再输出最终中文报告。"
                    ),
                    prefix,
                    on_event,
                )
            except AgentMaxIterationsError:
                # ② 收口轮：禁工具，只写报告
                original2, changed2 = _budget(_EXPERT_WRAPUP_ITERS)
                try:
                    try:
                        result = await run_interruptible_agent_reply(
                            agent,
                            _msg(
                                f"[系统] 你再次达到迭代上限（{exc}）。禁止再调用任何工具，"
                                "立即基于已完成的工具输出和分析，输出最终中文报告正文；"
                                "未完成的部分明确写「未完成」并说明卡在哪里。"
                            ),
                            prefix,
                            on_event,
                        )
                    except AgentMaxIterationsError:
                        raise exc from None
                    except asyncio.CancelledError:
                        raise
                finally:
                    _restore(original2, changed2)
            except asyncio.CancelledError:
                raise
        finally:
            _restore(original, changed)
    text = ""
    getter = getattr(result, "get_text_content", None)
    if callable(getter):
        try:
            text = (getter() or "").strip()
        except Exception:  # noqa: BLE001
            text = ""
    if text:
        return text

    # ── 空回复：上下文兜底 ──
    recovered = _extract_last_substantive_assistant_text(agent)
    if recovered:
        return (
            f"[系统提示] 以下内容由恢复机制从专家上下文提取（其最终消息为空或残缺），"
            f"内容可能不完整，如与后续证据冲突以后续证据为准：\n\n{recovered}"
        )

    # ── 空回复且无法恢复：补轮 ──
    # 补轮目的只是收口输出；与超迭代补轮一致临时收紧预算为 3，防止
    # "禁止再调用工具"被无视后再烧一整轮 ReAct（同 Agent 忙碌互斥下安全）。
    original_max_iters = getattr(
        getattr(agent, "react_config", None), "max_iters", None,
    )
    capped = False
    if isinstance(original_max_iters, int) and original_max_iters > 3:
        try:
            agent.react_config.max_iters = 3
            capped = True
        except Exception:  # noqa: BLE001 - 只读型/特殊 Agent 不强制收紧
            capped = False
    try:
        try:
            result = await run_interruptible_agent_reply(
                agent,
                _msg(
                    f"[系统] {name} 上一轮未返回任何文本内容。禁止再调用任何工具，"
                    "立即基于已完成的分析输出最终中文报告正文；没有结论也要说明"
                    "已验证的事实和未解决的问题。"
                ),
                prefix,
                on_event,
            )
        except AgentMaxIterationsError:
            return ""
    finally:
        if capped:
            agent.react_config.max_iters = original_max_iters
    getter = getattr(result, "get_text_content", None)
    if callable(getter):
        try:
            text = (getter() or "").strip()
        except Exception:  # noqa: BLE001
            text = ""
    return text


# ── 等待类工具的迭代豁免 ──
# AgentScope 的 ReAct 循环每完成一轮 reasoning-acting 就把 state.cur_iter +1，
# 而 check_experts(wait=true) 这类"阻塞等专家干活"的调用也算一轮。专家越能干
# （逆向/取证跑十几分钟），指挥官光等就被扣光预算——8734a1cf 会话 7 次
# check_experts 吃掉了 15 轮里的近一半，最后 max_iters 掐死。
# 这里给等待类工具一个显式豁免：工具执行期间把本轮迭代退回一格。
_WAIT_EXEMPT_ATTR = "_lingshu_wait_exempt"
# 单次 reply 最多豁免这么多轮。没有上限的话，模型只要每轮都调 check_experts
# 就能让 cur_iter 永远涨不上去（N → N-1 → N 循环），变成无限循环。
_WAIT_EXEMPT_LIMIT = 30
# AgentState 是 pydantic BaseModel（不允许挂任意属性），豁免计数放模块级
# 字典：key 为 (session_id, reply_id)，reply 切换后自然按新 key 重新计数。
_WAIT_EXEMPT_USED: dict[tuple[str, str], int] = {}


def _wait_exempt_key(state: Any) -> tuple[str, str]:
    session_id = str(getattr(state, "session_id", "") or "default")
    reply_id = str(
        getattr(getattr(state, "reply_context", None), "reply_id", "") or "default",
    )
    return session_id, reply_id


def wait_exempt_used(state: Any) -> int:
    """本 reply 已豁免的轮数（测试与审计用）。"""
    return _WAIT_EXEMPT_USED.get(_wait_exempt_key(state), 0)


def exempt_wait_iteration(state: Any) -> None:
    """把本轮 ReAct 迭代退回一格（等待类工具专用，有总量上限）。

    工具被调用时本轮 iteration 已计入 cur_iter；等待类工具的真正产出来自
    专家而非指挥官推理，因此退回这一格等价于"这次等待不消耗预算"。

    同一 reply 内最多豁免 _WAIT_EXEMPT_LIMIT 轮，防止"每轮都调等待工具"
    把计数器卡死形成无限循环。
    """
    try:
        key = _wait_exempt_key(state)
        used = _WAIT_EXEMPT_USED.get(key, 0)
        if used >= _WAIT_EXEMPT_LIMIT:
            return
        reply_ctx = getattr(state, "reply_context", None)
        cur = getattr(reply_ctx, "cur_iter", None)
        if isinstance(cur, int):
            reply_ctx.cur_iter = max(0, cur - 1)
        else:
            cur = getattr(state, "cur_iter", None)
            if not isinstance(cur, int):
                return
            state.cur_iter = max(0, int(cur) - 1)
        _WAIT_EXEMPT_USED[key] = used + 1
        # 防字典无界增长：保留最近 200 个 reply 的计数足够诊断
        if len(_WAIT_EXEMPT_USED) > 200:
            for stale in list(_WAIT_EXEMPT_USED)[:100]:
                _WAIT_EXEMPT_USED.pop(stale, None)
    except Exception:  # noqa: BLE001 — 豁免失败不影响工具本身
        pass


# 工具输出在线展示上限。完整输出仍在工作区产物里（shell 的
# artifacts/<role>/tool-*/stdout.txt），这里只限制 SSE/DB 的体量。
TOOL_RESULT_DISPLAY_MAX = 20_000


class ToolResultAccumulator:
    """按 tool_call_id 累积 AgentScope ToolResult 流事件。

    AgentScope 2.x 的 ToolCallEndEvent 不携带工具输出，真正的结果走
    ToolResultStart/TextDelta/DataDelta/End 事件。这里把文本增量攒成一份
    可展示的快照：超长时保留头尾各一半（尾部通常有 returncode/stderr 和
    scan 结论），中间以省略标记连接，同时记录原始总长度。
    """

    def __init__(self, max_chars: int = TOOL_RESULT_DISPLAY_MAX) -> None:
        self.max_chars = max(0, int(max_chars))
        self.head_limit = self.max_chars // 2
        self.tail_limit = self.max_chars - self.head_limit
        self._entries: dict[str, dict[str, Any]] = {}

    def _entry(self, tool_call_id: str, tool_name: str = "") -> dict[str, Any]:
        entry = self._entries.get(tool_call_id)
        if entry is None:
            entry = {
                "tool_call_id": tool_call_id,
                "tool_name": tool_name,
                "head": [],
                "head_chars": 0,
                "tail": "",
                "total_chars": 0,
            }
            self._entries[tool_call_id] = entry
        elif tool_name and not entry["tool_name"]:
            entry["tool_name"] = tool_name
        return entry

    def start(self, tool_call_id: str, tool_name: str = "") -> None:
        if not tool_call_id:
            return
        # 同一个 tool_call_id 只会有一个 Start；重复时以最后一次为准。
        self._entries.pop(tool_call_id, None)
        self._entry(tool_call_id, tool_name)

    def add_text(self, tool_call_id: str, delta: str) -> None:
        if not tool_call_id or not delta:
            return
        entry = self._entry(tool_call_id)
        entry["total_chars"] += len(delta)
        head_room = self.head_limit - entry["head_chars"]
        if head_room > 0:
            head_chunk = delta[:head_room]
            entry["head"].append(head_chunk)
            entry["head_chars"] += len(head_chunk)
            delta = delta[head_room:]
        if delta and self.tail_limit > 0:
            tail = entry["tail"] + delta
            entry["tail"] = tail[-self.tail_limit:]

    def payload(
        self, tool_call_id: str, *, state: Any = "",
    ) -> dict[str, Any] | None:
        entry = self._entries.get(tool_call_id)
        if entry is None:
            return None
        head = "".join(entry["head"])
        tail = entry["tail"]
        kept_chars = len(head) + len(tail)
        total_chars = entry["total_chars"]
        truncated = total_chars > kept_chars
        output = head + tail
        if truncated:
            omitted = max(0, total_chars - kept_chars)
            output = (
                f"{head}\n\n……（中间 {omitted} 字符已省略，"
                f"完整输出见任务产物）……\n\n{tail}"
            )
        return {
            "tool_call_id": tool_call_id,
            "tool_name": entry["tool_name"],
            "output": output,
            "output_chars": total_chars,
            "omitted_chars": max(0, total_chars - kept_chars),
            "truncated": truncated,
            "state": str(getattr(state, "value", state) or ""),
        }

    def finish(self, tool_call_id: str, *, state: Any = "") -> dict[str, Any] | None:
        """结束一个 tool_call，返回快照；即使没有文本也要留下状态事实。"""
        if not tool_call_id:
            return None
        payload = self.payload(tool_call_id, state=state)
        self._entries.pop(tool_call_id, None)
        if payload is not None:
            return payload
        return {
            "tool_call_id": tool_call_id,
            "tool_name": "",
            "output": "",
            "output_chars": 0,
            "truncated": False,
            "state": str(getattr(state, "value", state) or ""),
        }

    def flush(self) -> list[dict[str, Any]]:
        """流被中断时冲刷未结束的条目，避免半截输出丢失。"""
        payloads = [
            dict(self.payload(tool_call_id, state="interrupted") or {})
            for tool_call_id in list(self._entries)
        ]
        self._entries.clear()
        return [payload for payload in payloads if payload.get("tool_call_id")]


async def stream_agent_reply(
    agent: Agent,
    inputs: Msg | list[Msg] | None = None,
    prefix: str = "",
    on_event: Callable[..., None] | None = None,
) -> Msg:
    """调用 agent 并流式输出到控制台，返回最终 Msg。

    Args:
        agent: 要调用的 Agent。
        inputs: 输入消息。
        prefix: 每个文本块起始行的前缀标签，如 "[Brain] "（仅打印一次）。
        on_event: 可选回调 (event_type, payload) → None，用于 Web SSE 推送。

    Returns:
        agent.reply() 返回的最终 Msg。
    """
    final_msg: Msg | None = None
    interrupted_reply_seen = False
    agent_name = agent.name if hasattr(agent, "name") else prefix.strip("[] ")
    # 这是一次模型 ReAct reply 的生命周期计数，而非工具动作计数。它用于
    # 区分「模型 API/流断开」「工具已回填但模型静默结束」和「模型超迭代」。
    # 仅记录长度、事件数与终态枚举，绝不记录提示词、密钥或完整思考内容。
    diagnostics = {
        "text_chars": 0,
        "thinking_chars": 0,
        "tool_calls_started": 0,
        "tool_calls_finished": 0,
        "tool_results_finished": 0,
        "final_messages": 0,
    }

    def _emit(event_type: str, **payload: Any) -> None:
        if on_event is not None:
            payload.setdefault("agent", agent_name)
            on_event(event_type, **payload)

    roster = _EXPERT_ROSTER.get()
    if roster is not None and agent_name not in roster:
        roster.add(agent_name)
        _, separator, specialty = agent_name.partition(" - ")
        _emit(
            "expert_joined",
            expert_name=agent_name,
            specialty=specialty if separator else agent_name,
        )

    _emit("agent_reply_started", agent=agent_name)

    async def _consume_reply_stream() -> None:
        nonlocal final_msg, interrupted_reply_seen
        # 惰性发送：文本/思考块直到出现首个非空 delta 才发 _start。
        # 空块（模型无实际内容）不发 start/end，避免 web 端出现空气泡。
        text_started = False
        thinking_started = False
        # 工具结果：ToolCallEnd 没有 output，真正的内容在 ToolResult* 事件里。
        tool_results = ToolResultAccumulator()

        def _finish_open_blocks(*, interrupted: bool = False) -> None:
            """终结已经展示的流式块，确保中断不会留下可被覆盖的临时消息。"""
            nonlocal text_started, thinking_started
            if text_started:
                print(flush=True)
                _emit("text_end", agent=agent_name, interrupted=interrupted)
                text_started = False
            if thinking_started:
                print(flush=True)
                _emit("thinking_end", agent=agent_name, interrupted=interrupted)
                thinking_started = False

        try:
            async for evt_or_msg in agent.reply_stream(
                inputs=inputs,
                yield_final_msg=True,
            ):
                if isinstance(evt_or_msg, Msg):
                    # 某些模型适配器不会在最终 Msg 前发送 BlockEnd。先封口，
                    # 后续 message 事件才能与刚完成的全文稳定去重。
                    _finish_open_blocks()
                    final_msg = evt_or_msg
                    diagnostics["final_messages"] += 1
                    if (
                        getattr(evt_or_msg, "finished_reason", None)
                        == ReplyFinishedReason.INTERRUPTED
                    ):
                        # reply_stream(yield_final_msg=True) 在部分 AgentScope
                        # 路径中会在中断消息后再产出一个空聚合 Msg。单独记住
                        # 中断标志，避免被后一个 Msg 覆盖。
                        interrupted_reply_seen = True
                    content = evt_or_msg.get_text_content() or ""
                    if content:
                        _emit("message", content=content)
                elif isinstance(evt_or_msg, TextBlockStartEvent):
                    # 防御异常事件序列：新块开始前先保留上一块的已有内容。
                    if text_started:
                        print(flush=True)
                        _emit("text_end", agent=agent_name)
                    text_started = False  # 重置，等待首个非空 delta
                elif isinstance(evt_or_msg, TextBlockDeltaEvent):
                    delta = evt_or_msg.delta or ""
                    if not text_started and not delta.strip():
                        continue  # 块开头纯空白：不建气泡
                    if not text_started:
                        text_started = True
                        print(f"{prefix}", end="", flush=True)
                        _emit("text_start", agent=agent_name)
                    if delta:
                        diagnostics["text_chars"] += len(delta)
                        print(delta, end="", flush=True)
                        _emit("text_delta", delta=delta, agent=agent_name)
                elif isinstance(evt_or_msg, TextBlockEndEvent):
                    if text_started:
                        print(flush=True)
                        _emit("text_end", agent=agent_name)
                    text_started = False
                elif isinstance(evt_or_msg, ThinkingBlockStartEvent):
                    if thinking_started:
                        print(flush=True)
                        _emit("thinking_end", agent=agent_name)
                    thinking_started = False  # 重置，等待首个非空思考 delta
                elif isinstance(evt_or_msg, ThinkingBlockDeltaEvent):
                    delta = _clean_thinking_delta(evt_or_msg.delta)
                    if not delta:
                        continue  # 空 <think> 标签残留/纯空白：不打印、不广播、不入库
                    diagnostics["thinking_chars"] += len(delta)
                    if not thinking_started:
                        thinking_started = True
                        print(f"{prefix}🧠 ", end="", flush=True)
                        _emit("thinking_start", agent=agent_name)
                    print(delta, end="", flush=True)
                    _emit("thinking_delta", delta=delta, agent=agent_name)
                elif isinstance(evt_or_msg, ThinkingBlockEndEvent):
                    if thinking_started:
                        print(flush=True)
                        _emit("thinking_end", agent=agent_name)
                    thinking_started = False
                elif isinstance(evt_or_msg, ToolCallStartEvent):
                    diagnostics["tool_calls_started"] += 1
                    print(f"\n{prefix}🔧 [{evt_or_msg.tool_call_name}] ", end="", flush=True)
                    _emit("tool_call_start",
                          agent=agent_name,
                          tool_call_id=evt_or_msg.tool_call_id,
                          tool_name=evt_or_msg.tool_call_name)
                elif isinstance(evt_or_msg, ToolCallDeltaEvent):
                    print(evt_or_msg.delta, end="", flush=True)
                    _emit("tool_call_delta",
                          agent=agent_name,
                          tool_call_id=evt_or_msg.tool_call_id,
                          delta=evt_or_msg.delta)
                elif isinstance(evt_or_msg, ToolCallEndEvent):
                    diagnostics["tool_calls_finished"] += 1
                    print("", flush=True)
                    # AgentScope 版本/工具类型不同，结果字段可能叫 output/result/content；
                    # 有则一并转发给 WebUI 的工具审计面板，缺失时仍保留完整参数。
                    tool_output = (
                        getattr(evt_or_msg, "output", None)
                        or getattr(evt_or_msg, "result", None)
                        or getattr(evt_or_msg, "content", None)
                        or ""
                    )
                    _emit("tool_call_end",
                          agent=agent_name,
                          tool_call_id=evt_or_msg.tool_call_id,
                          tool_name=getattr(evt_or_msg, "tool_call_name", ""),
                          output=str(tool_output),
                          # ToolCallEnd 只有在工具结果回填至 AgentScope 流后才会
                          # 出现；即使某些适配器不暴露 output，也要留下该事实。
                          result_returned=True,
                          result_chars=len(str(tool_output)),
                          result_field=(
                              "output" if getattr(evt_or_msg, "output", None) is not None
                              else "result" if getattr(evt_or_msg, "result", None) is not None
                              else "content" if getattr(evt_or_msg, "content", None) is not None
                              else "none"
                          ))
                elif isinstance(evt_or_msg, ToolResultStartEvent):
                    tool_results.start(
                        evt_or_msg.tool_call_id,
                        getattr(evt_or_msg, "tool_call_name", ""),
                    )
                elif isinstance(evt_or_msg, ToolResultTextDeltaEvent):
                    tool_results.add_text(
                        evt_or_msg.tool_call_id, evt_or_msg.delta or "",
                    )
                elif isinstance(evt_or_msg, ToolResultDataDeltaEvent):
                    # 图片/二进制结果不进文本输出；前端只提示“无文本结果”。
                    continue
                elif isinstance(evt_or_msg, ToolResultEndEvent):
                    diagnostics["tool_results_finished"] += 1
                    payload = tool_results.finish(
                        evt_or_msg.tool_call_id, state=evt_or_msg.state,
                    )
                    if payload is not None:
                        _emit("tool_result", agent=agent_name, **payload)
        finally:
            # 官方中断是 task.cancel()。无论取消落在哪个 await 点，都先把已
            # 展示的部分内容固化为 end 事件，避免 UI/DB 只剩悬挂快照。
            _finish_open_blocks(interrupted=asyncio.current_task().cancelling() > 0)
            # 未收到 ToolResultEnd 的条目（中断/异常）也要把已累积的输出发给
            # 前端，否则控制台只看到工具参数、看不到已经打印的结果。
            for payload in tool_results.flush():
                _emit("tool_result", agent=agent_name, **payload)

    # 官方中断机制要求 cancel 直接承载 reply_stream 的 task。
    parent_task = asyncio.current_task()
    reply_task = asyncio.create_task(
        _consume_reply_stream(),
        name=f"agent-reply:{agent_name}",
    )
    agent_tasks = _AGENT_TASKS.get()
    reply_task._lingshu_parent_agent_task = (
        parent_task if agent_tasks is not None and parent_task in agent_tasks else None
    )
    if agent_tasks is not None:
        agent_tasks.add(reply_task)
    try:
        await reply_task
    except Exception as exc:
        _emit(
            "agent_reply_error",
            agent=agent_name,
            error_type=type(exc).__name__,
            message=str(exc)[:1000],
            **diagnostics,
        )
        raise
    except asyncio.CancelledError:
        _emit("agent_reply_cancelled", agent=agent_name, **diagnostics)
        reply_task.cancel()
        await asyncio.gather(reply_task, return_exceptions=True)
        raise
    finally:
        if agent_tasks is not None:
            agent_tasks.discard(reply_task)

    if final_msg is None:
        _emit("agent_reply_error", agent=agent_name, error_type="MissingFinalMessage",
              message="Agent reply stream ended without a final message", **diagnostics)
        raise RuntimeError("Agent did not produce a final message.")
    final_text = final_msg.get_text_content() or ""
    finished_reason = getattr(final_msg, "finished_reason", None)
    _emit(
        "agent_reply_finished",
        agent=agent_name,
        finished_reason=(getattr(finished_reason, "value", None) or str(finished_reason or "")),
        final_text_chars=len(final_text),
        final_text_empty=not bool(final_text.strip()),
        **diagnostics,
    )
    # AgentScope 处理中断后不会抛 CancelledError，而是以 finished_reason=
    # INTERRUPTED 的最终消息正常返回（并发工具路径会吞掉取消）。此处将其
    # 还原为 CancelledError，使中断信号沿 dispatch_* → Orchestrator 主循环
    # → run_mission 传播，触发统一的后台进程清理与 cancelled 终态收敛。
    if (
        interrupted_reply_seen
        or finished_reason
        == ReplyFinishedReason.INTERRUPTED
    ):
        raise asyncio.CancelledError()
    # 超迭代（EXCEED_MAX_ITERS）同样以最终消息正常返回，但其文本是
    # "The maximum reasoning-acting iterations are exceeded." 这类占位串，
    # 不应被当成有效报告。此处抛出 AgentMaxIterationsError，由 dispatch_*
    # / 主循环统一收敛（P1 熔断）。
    if finished_reason == ReplyFinishedReason.EXCEED_MAX_ITERS:
        raise AgentMaxIterationsError(
            f"Agent {agent_name} 达到最大推理迭代次数（max_iters），本轮未产出有效结果"
        )
    return final_msg


class AllowedFunctionTool(FunctionTool):
    """允许执行已在函数内部完成参数和范围校验的工具。"""

    async def check_permissions(self, *_args, **_kwargs) -> PermissionDecision:
        return PermissionDecision(
            behavior=PermissionBehavior.ALLOW,
            message="已通过灵枢内部范围校验",
        )


_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_EMPTY_TAG = re.compile(r"^\s*</?(?:think)>\s*$", re.IGNORECASE)


def _clean_thinking_delta(delta: str) -> str:
    """清洗思考流里的特殊标签残留（llama.cpp/Qwen 偶发把 <think> 当内容输出）。

    仅当整段 delta 就是空 <think>/</think> 标签或纯空白时清空，正常思考不受影响。
    """
    if not delta:
        return delta
    if _EMPTY_TAG.fullmatch(delta) or not delta.strip():
        return ""
    return delta
_NETWORK_TOOL_NAMES = frozenset({
    "nmap", "masscan", "amass", "subfinder", "theharvester", "dnsrecon",
    "feroxbuster", "curl", "wget", "whatweb", "nikto", "gobuster", "dirb",
    "ffuf", "wfuzz", "wpscan", "joomscan", "sqlmap", "commix", "hydra",
    "medusa", "netexec", "crackmapexec", "evil-winrm", "certipy",
    "certipy-ad", "bloodhound-python", "responder",
    "bettercap", "aircrack-ng", "nc", "netcat", "ssh", "scp", "socat",
    "msfconsole",
})
# 抓包/解析工具（tcpdump / tshark）刻意不在上表：它们只被动读流量或读 PCAP，
# 不向目标发包。把它们当"出网工具"会要求命令里出现授权目标，BPF 过滤器里的
# 攻击源 IP 就会被范围校验拦下——IR 最核心的取证动作直接做不了。
# 命令位（行首、分隔符后、sudo/env 之后）——`grep reboot /var/log/syslog`
# 是日志检索，`reboot` 才是重启，按词边界一律拦会把合法取证挡死。
_CMD_POSITION = r"(?:^|[;&|]\s*|(?:sudo|doas|env)\s+(?:-\S+\s+)*)"

_DENIED = [
    re.compile(r"\brm\s+-[^\n]*r[^\n]*f\s+/(?:\s|$)"),
    re.compile(
        rf"{_CMD_POSITION}(?:reboot|shutdown|poweroff|halt)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bmkfs(?:\.|\s)", re.IGNORECASE),
    re.compile(r"\bdd\s+[^\n]*\bof=/dev/", re.IGNORECASE),
    re.compile(r":\(\)\s*\{\s*:\|:&\s*;\s*\}\s*;\s*:"),
    # IR 场景最容易误伤的三个动作：清空防火墙、停关键服务、无差别杀进程。
    # 真正的处置要走独立的处置通道（带确认与回滚），不能在 scoped_shell 里做。
    re.compile(r"\biptables\s+-(?:F|X)\b", re.IGNORECASE),
    re.compile(
        rf"{_CMD_POSITION}systemctl\s+(?:stop|disable|mask|reboot|poweroff|halt|shutdown)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bpkill\b", re.IGNORECASE),
    re.compile(rf"{_CMD_POSITION}kill\s+(?:-9|-KILL|-SIGKILL)\b", re.IGNORECASE),
    re.compile(r"\bshred\b", re.IGNORECASE),
]


def _parse_target(target: str) -> tuple[str | None, str | None]:
    """从 target 字符串中提取 IP 和期望在命令中出现的标识。

    Returns:
        (ip, identifier): ip 为纯 IP 或 None（hostname），identifier 为命令中必须包含的字符串。
    """
    # 尝试解析为 IP:port 或纯 IP
    if ":" in target:
        host_part, _, port_part = target.partition(":")
        try:
            ip = str(ipaddress.ip_address(host_part))
            # 命令只需包含 IP 或 host_part，不需要 port
            return ip, host_part
        except ValueError:
            pass  # 不是有效 IP，当做 hostname:port
    else:
        try:
            return str(ipaddress.ip_address(target)), target
        except ValueError:
            pass
    # hostname 或无端口的目标
    return None, target


def _command_invokes_network_tool(command: str) -> bool:
    """按 shell 词法识别每个命令段的网络工具，支持绝对路径和 sudo/env。

    这里只负责识别是否应触发目标存在性检查；实际执行仍由 scoped_shell，
    IP/域名范围继续交给 ScopeRegistry 判断。
    """
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|")
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        # 引号不闭合最终也无法由 shell 正常、安全执行，提前拒绝。
        raise ValueError("命令包含不完整的 shell 引号") from None

    for token in tokens:
        if token and all(char in ";&|" for char in token):
            continue
        # 扫描整个命令段而非只看第一个 token，可覆盖 sudo -u、env -i、
        # timeout --signal 等包装形式。少量保守误报优于范围校验绕过。
        if Path(token).name.lower() in _NETWORK_TOOL_NAMES:
            return True
    return False


# 域名形态 token（用于把命令里的主机名与授权目标做近似比对）。
# 前向断言放行紧邻 / : 等符号，覆盖裸域名与 http(s)://host 两种写法；
# 相似度闸门（cutoff）保证文件名等噪声不会被误报。
_HOSTNAME_TOKEN_RE = re.compile(
    r"(?<![\w.-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,})(?![\w.-])"
)

# 同一范围拒绝原因连续出现达到该次数后，报错文本追加熔断级纠正提示
_REJECTION_BREAKER_THRESHOLD = 3


def _authorized_target_labels(target: str, registry: "ScopeRegistry | None") -> list[str]:
    """汇总当前所有授权目标标识（去重、保序），供拒绝信息原文回显。"""
    labels: list[str] = []
    target_ip, target_id = _parse_target(target)
    for candidate in (target, target_id):
        if candidate and candidate not in labels:
            labels.append(candidate)
    if registry is not None:
        snapshot = registry.snapshot()
        for group in ("hostnames", "ips"):
            for value in snapshot.get(group, []):
                if value not in labels:
                    labels.append(value)
    return labels


def _find_near_miss_host(
    command: str,
    authorized: Iterable[str],
    cutoff: float = 0.8,
) -> str:
    """找出命令中与授权主机名高度相似、疑似拼写错误的域名。

    仅在网络校验即将拒绝时调用；返回空串表示没有值得指出的近似项。
    比对前把「host:port」形式的授权目标归一化为纯主机名，避免把
    命令里正确书写的裸主机名误判为拼写错误。
    """
    auth_hosts: set[str] = set()
    for item in authorized:
        if not item or not any(ch.isalpha() for ch in item):
            continue
        auth_hosts.add(item.lower().partition(":")[0])
    if not auth_hosts:
        return ""
    matches: set[str] = set()
    for token in _HOSTNAME_TOKEN_RE.findall(command):
        lowered = token.lower()
        if lowered in auth_hosts:
            continue
        close = difflib.get_close_matches(lowered, sorted(auth_hosts), n=1, cutoff=cutoff)
        if close and close[0] != lowered:
            matches.add(token)
    # 多个近似项时全部列出，让模型自行对应修正
    return "、".join(sorted(matches))


class ScopedRejectionBreaker:
    """跟踪同一范围拒绝原因的连续出现次数，达到阈值后在错误文本追加升级提示。

    每个工具闭包实例独立持有状态：一旦有命令成功执行即重置计数。
    错误文本直接回传给发起调用的 LLM，因此升级提示就是纠错注入通道。
    """

    def __init__(self, threshold: int | None = None) -> None:
        self._threshold = max(2, int(threshold or _REJECTION_BREAKER_THRESHOLD))
        self._last_reason = ""
        self._streak = 0

    def record(self, reason: str) -> str:
        if reason == self._last_reason:
            self._streak += 1
        else:
            self._last_reason = reason
            self._streak = 1
        if self._streak < self._threshold:
            return ""
        if "授权目标" in reason:
            advice = (
                "请停止发送仅调整参数的命令变体："
                "把上方拒绝信息中「」内的授权目标字符串原样复制进命令，"
                "并逐字符核对主机名拼写是否与之一致。"
            )
        else:
            advice = (
                "请停止重复同类命令：完整阅读拒绝原因并调整方向"
                "（如需触达范围外地址，先由 Orchestrator 调用 request_scope_expansion 审批）。"
            )
        return (
            f"\n[范围护栏熔断] 同一拒绝原因已连续出现 {self._streak} 次。{advice}"
        )

    def reset(self) -> None:
        self._last_reason = ""
        self._streak = 0


def _validate_scoped_command(
    command: str,
    target: str,
    registry: ScopeRegistry | None = None,
) -> None:
    if not command.strip() or len(command) > 12000 or "\x00" in command:
        raise ValueError("命令为空、过长或包含非法字符")
    if any(pattern.search(command) for pattern in _DENIED):
        raise PermissionError("命令命中本机破坏性操作拦截规则")

    target_ip, target_id = _parse_target(target)
    uses_network_tool = _command_invokes_network_tool(command)

    # ── IP 白名单检查（仅对网络工具生效）──
    # 本地分析命令里的 IP 是**数据**：日志行、PCAP 内容、哈希旁边的地址。
    # 此前对整条命令做 IPv4 白名单，于是 `grep 45.33.32.156 /var/log/auth.log`、
    # `tcpdump -r case.pcap host 45.33.32.156` 这些蓝队核心动作被直接拒绝——
    # 机制卡住了合法分析，却拦不住真正的破坏（破坏性动作由 _DENIED 负责）。
    # 出网能力仍受控：网络工具既要做目标存在性检查，也要过 IP 白名单。
    if uses_network_tool and registry is not None:
        foreign_ips: set[str] = set()
        for candidate in _IPV4_RE.findall(command):
            try:
                normalized = str(ipaddress.ip_address(candidate))
            except ValueError:
                continue
            # 原始工具 target 本身就是本轮已确认的授权输入。即使旧会话
            # 尚未持久化 authorized_scope，也不能把它误判为范围外 IP。
            if target_ip and normalized == target_ip:
                continue
            if not registry.is_ip_allowed(normalized):
                foreign_ips.add(normalized)
        if foreign_ips:
            raise PermissionError(
                f"命令包含授权范围外 IP: {', '.join(sorted(foreign_ips))}。"
                f"如需探测内网主机，请先由 Orchestrator 调用 request_scope_expansion 审核授权。"
            )
    elif uses_network_tool:
        allowed_ips = {"127.0.0.1", "0.0.0.0"}
        if target_ip:
            allowed_ips.add(target_ip)
        foreign_ips = set()
        for candidate in _IPV4_RE.findall(command):
            try:
                normalized = str(ipaddress.ip_address(candidate))
            except ValueError:
                continue
            if normalized not in allowed_ips:
                foreign_ips.add(normalized)
        if foreign_ips:
            raise PermissionError(f"命令包含授权范围外 IP: {', '.join(sorted(foreign_ips))}")

    # ── 网络工具目标检查 ──
    if uses_network_tool:
        if target_id in command or target in command:
            return
        if registry is not None and registry.is_any_target_in_command(command):
            return
        authorized = _authorized_target_labels(target, registry)
        message = (
            "网络命令必须显式包含本次授权目标。"
            f"授权目标原文：「{'」或「'.join(authorized)}」。"
            "请原样复制该字符串，不要凭记忆重写主机名。"
        )
        near_miss = _find_near_miss_host(command, authorized)
        if near_miss:
            message += (
                f"检测到疑似拼写错误：「{near_miss}」（与授权目标高度相似），"
                "请逐字符修正后重试。"
            )
        raise PermissionError(message)


async def _judge_before_exec(
    command: str,
    *,
    tool_name: str,
    workdir: str,
    judge: Any | None,
) -> None:
    """灰区裁决：静态校验已通过、子进程未创建时调用；deny 直接抛 PermissionError。

    裁决器内部只看 (tool, command, cwd)，不带对话历史（判官输入收窄是反注入边界）。
    未命中灰区规则时零 LLM 开销；模型不可用则放行（静态闸门仍然生效）。
    """
    if judge is None:
        return
    try:
        verdict = await judge.review(command, tool_name=tool_name, cwd=workdir)
    except Exception as exc:  # noqa: BLE001 — 裁决器自身异常按 fail-closed 处理
        raise PermissionError(
            f"灰区命令裁决失败（{type(exc).__name__}: {exc}），已按最保守策略拒绝。"
            "如确需执行，请请求人工审批。"
        ) from exc
    if getattr(verdict, "denied", False):
        rule = getattr(verdict, "rule", "") or "gray_zone"
        reason = getattr(verdict, "reason", "") or "裁决层拒绝"
        raise PermissionError(
            f"灰区命令被裁决层拒绝（{rule}）：{reason}。"
            "请改用更温和的等价命令，或调用 request_exploitation_approval 请求人工审批。"
        )


async def _run_scoped_command(
    command: str,
    *,
    target: str,
    workdir: str,
    timeout: int,
    registry: ScopeRegistry | None = None,
    role: str = "",
    artifacts_root: Path | None = None,
    return_tail: int = 4000,
    seq: int = 1,
    tool_name: str = "scoped_shell",
    command_index: int | None = None,
    judge: Any | None = None,
) -> str:
    """执行单条受范围约束的命令 — scoped_shell 与 parallel_scoped_shell 共用执行体。

    Args:
        command: 要执行的 shell 命令；所有网络命令必须显式包含授权目标。
        target: 授权目标（用于命令范围校验）。
        workdir: 命令执行目录。
        timeout: 命令超时秒数。
        registry: 动态授权范围注册表（可选）。
        role: 调用方角色（recon/attack/...），用于 artifacts 子目录。
        artifacts_root: Workspace v2 根；提供时启用流式 artifacts。
        return_tail: v2 模式下返回值携带的尾部字节数。
        seq: artifacts 目录序号（tool-{seq:04d}）。
        tool_name: manifest 中记录的工具名（并行工具传 parallel_scoped_shell）。
        command_index: 并行工具的子命令序号；非 None 时写入 manifest 供审计。
        judge: 灰区裁决器（Tools/judge.ShellJudge）；None 表示不接裁决层。
    """
    _validate_scoped_command(command, target, registry)
    await _judge_before_exec(command, tool_name=tool_name, workdir=workdir, judge=judge)
    started_at = datetime.now(timezone.utc).astimezone().isoformat()

    # ── v2 模式：准备 artifacts 目录 ──
    tool_dir: Path | None = None
    stdout_path: Path | None = None
    stderr_path: Path | None = None
    if artifacts_root is not None:
        tool_dir = artifacts_root / "artifacts" / (role or "agent") / f"tool-{seq:04d}"
        tool_dir.mkdir(parents=True, exist_ok=True)
        stdout_path = tool_dir / "stdout.txt"
        stderr_path = tool_dir / "stderr.txt"

    # 部署可将独立 Wine/QEMU 运行时置于项目之外。仅把受信任 .env 中的
    # 目录及 QEMU 私有库注入子进程：目录清单能通过绝对路径发现可用性，
    # Agent 仍可使用稳定命令，不必知道客户机绝对路径。不会修改父进程环境。
    command_env = os.environ.copy()
    runtime_dirs: list[str] = []
    for bin_dir_var, command_var in (
        ("LINGSHU_WINE_BIN_DIR", "LINGSHU_WINE_CMD"),
        ("LINGSHU_QEMU_BIN_DIR", "LINGSHU_QEMU_CMD"),
    ):
        configured_bin_dir = os.getenv(bin_dir_var, "").strip()
        configured_command = os.getenv(command_var, "").strip()
        if configured_bin_dir:
            runtime_dirs.append(configured_bin_dir)
        if configured_command and os.path.isabs(configured_command):
            runtime_dirs.append(str(Path(configured_command).expanduser().parent))
    valid_runtime_dirs = [
        directory for directory in dict.fromkeys(runtime_dirs)
        if Path(directory).expanduser().is_dir()
    ]
    if valid_runtime_dirs:
        inherited_path = command_env.get("PATH", "")
        command_env["PATH"] = os.pathsep.join([*valid_runtime_dirs, inherited_path])
    qemu_library_dir = os.getenv("LINGSHU_QEMU_LIB_DIR", "").strip()
    if qemu_library_dir and Path(qemu_library_dir).expanduser().is_dir():
        inherited_libraries = command_env.get("LD_LIBRARY_PATH", "")
        command_env["LD_LIBRARY_PATH"] = os.pathsep.join(
            item for item in (qemu_library_dir, inherited_libraries) if item
        )

    proc = await asyncio.create_subprocess_shell(
        command,
        cwd=workdir,
        env=command_env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )
    tracker = _PROCESS_TRACKER.get()
    if tracker is not None:
        tracker.register(proc.pid)

    timed_out = False
    cancelled = False
    try:
        if stdout_path is not None:
            # v2：流式落盘，内存只保留尾部与哈希
            out_size, err_size, out_tail, err_tail, out_sha, err_sha = (
                await asyncio.wait_for(
                    _stream_to_artifact(proc, stdout_path, stderr_path, return_tail),
                    timeout=timeout,
                )
            )
            stdout_text = out_tail
            stderr_text = err_tail
            # drain 完成后进程可能尚未被事件循环收割，显式等待退出码
            await proc.wait()
            finished_at = datetime.now(timezone.utc).astimezone().isoformat()
            returncode = proc.returncode
            manifest_entry: dict[str, Any] = {
                "timestamp": finished_at,
                "role": role or "agent",
                "tool": tool_name,
                "command": command,
                "started_at": started_at,
                "finished_at": finished_at,
                "returncode": returncode,
                "timed_out": False,
                "stdout": {
                    "path": f"artifacts/{role or 'agent'}/tool-{seq:04d}/stdout.txt",
                    "bytes": out_size,
                    "sha256": out_sha,
                },
                "stderr": {
                    "path": f"artifacts/{role or 'agent'}/tool-{seq:04d}/stderr.txt",
                    "bytes": err_size,
                    "sha256": err_sha,
                },
            }
            if command_index is not None:
                manifest_entry["command_index"] = command_index
            # 追加 manifest 条目
            _append_manifest(artifacts_root, manifest_entry)
            relative_out = f"artifacts/{role or 'agent'}/tool-{seq:04d}/stdout.txt"
            return (
                f"<returncode>{returncode}</returncode>"
                f"<stdout_artifact>{relative_out} bytes={out_size} sha256={out_sha[:16]}</stdout_artifact>"
                f"<stdout_tail>{stdout_text}</stdout_tail>"
                f"<stderr_tail>{stderr_text}</stderr_tail>"
            )
        # ── legacy：内存截断（向后兼容） ──
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        out = stdout.decode("utf-8", errors="replace")[-20000:]
        err = stderr.decode("utf-8", errors="replace")[-6000:]
        return (
            f"<returncode>{proc.returncode}</returncode>"
            f"<stdout>{out}</stdout><stderr>{err}</stderr>"
        )
    except asyncio.TimeoutError:
        timed_out = True
        if tracker is not None:
            await tracker.terminate_group(proc.pid)
        else:
            os.killpg(proc.pid, signal.SIGKILL)
        await proc.wait()
        if artifacts_root is not None and stdout_path is not None:
            # 超时后把剩余输出收尾落盘
            try:
                out_size, err_size, out_tail, err_tail, out_sha, err_sha = (
                    await _stream_to_artifact(proc, stdout_path, stderr_path, return_tail)
                )
            except Exception:  # noqa: BLE001
                out_size = err_size = 0
                out_tail = err_tail = out_sha = err_sha = ""
            timeout_entry: dict[str, Any] = {
                "timestamp": datetime.now(timezone.utc).astimezone().isoformat(),
                "role": role or "agent",
                "tool": tool_name,
                "command": command,
                "started_at": started_at,
                "finished_at": datetime.now(timezone.utc).astimezone().isoformat(),
                "returncode": -1,
                "timed_out": True,
                "stdout": {
                    "path": f"artifacts/{role or 'agent'}/tool-{seq:04d}/stdout.txt",
                    "bytes": out_size,
                    "sha256": out_sha,
                },
                "stderr": {
                    "path": f"artifacts/{role or 'agent'}/tool-{seq:04d}/stderr.txt",
                    "bytes": err_size,
                    "sha256": err_sha,
                },
            }
            if command_index is not None:
                timeout_entry["command_index"] = command_index
            _append_manifest(artifacts_root, timeout_entry)
            return (
                f"<returncode>-1</returncode>"
                f"<stdout_artifact>artifacts/{role or 'agent'}/tool-{seq:04d}/stdout.txt"
                f" bytes={out_size} sha256={out_sha[:16] if out_sha else ''}</stdout_artifact>"
                f"<stderr>命令超过 {timeout} 秒，已终止（完整输出已落盘）</stderr>"
                f"<stdout_tail>{out_tail}</stdout_tail>"
            )
        return f"<returncode>-1</returncode><stderr>命令超过 {timeout} 秒，已终止</stderr>"
    except asyncio.CancelledError:
        cancelled = True
        if tracker is not None:
            await tracker.terminate_group(proc.pid)
        else:
            os.killpg(proc.pid, signal.SIGKILL)
        await proc.wait()
        raise
    finally:
        if cancelled and artifacts_root is not None:
            # 取消时尽量留痕
            try:
                await _stream_to_artifact(proc, stdout_path, stderr_path, return_tail)
            except Exception:  # noqa: BLE001
                pass


def create_scoped_shell_tool(
    target: str,
    cwd: str | Path,
    timeout: int,
    registry: ScopeRegistry | None = None,
    *,
    role: str = "",
    artifact_root: str | Path | None = None,
    return_tail: int = 4000,
    read_only: bool = False,
    judge: Any | None = None,
) -> AllowedFunctionTool:
    """创建仅允许触达指定目标的 Shell 工具。

    Args:
        target: 授权目标（用于命令范围校验）。
        cwd: 命令执行目录。
        timeout: 命令超时秒数。
        registry: 动态授权范围注册表（可选）。
        role: 调用方角色（recon/attack/...），用于 artifacts 子目录。
        artifact_root: Workspace v2 根（WorkDir/v2/sessions/...）。提供时
            启用流式 artifacts：stdout/stderr 直接写入
            ``artifacts/{role}/tool-{seq}/``，返回值只含尾部+摘要+相对引用，
            不再硬截断 20KB/6KB；同时维护 ``artifacts/manifest.jsonl``。
            为 None 时保持旧行为（内存截断，向后兼容）。
        return_tail: v2 模式下返回值携带的尾部字节数。
        read_only: 只读模式（快速模式指挥官用）：整条命令（含管道每段）
            必须命中白名单命令，禁止重定向；执行类操作应派专家 Agent。
        judge: 灰区裁决器（Tools/judge.ShellJudge）；None 表示不接裁决层。
    """
    workdir = str(Path(cwd).resolve())
    artifacts_root = Path(artifact_root).resolve() if artifact_root is not None else None
    seq_counter = itertools.count(1)
    breaker = ScopedRejectionBreaker()


    async def scoped_shell(command: str) -> str:
        """在 Kali 中执行受范围约束的命令。

        Args:
            command: 要执行的 shell 命令；所有网络命令必须显式包含授权目标。
        """
        if read_only:
            check = _check_read_only_command(command)
            if check is not None:
                return check
        try:
            result = await _run_scoped_command(
                command,
                target=target,
                workdir=workdir,
                timeout=timeout,
                registry=registry,
                role=role,
                artifacts_root=artifacts_root,
                return_tail=return_tail,
                seq=next(seq_counter),
                judge=judge,
            )
        except PermissionError as exc:
            hint = breaker.record(str(exc))
            raise PermissionError(f"{exc}{hint}") from None
        breaker.reset()
        return result

    return AllowedFunctionTool(
        scoped_shell,
        name="scoped_shell",
        description=(
            "在 Kali 中执行仅限当前授权目标的命令，并返回退出码、标准输出和错误。"
            + ("（只读模式：仅允许本地查验类白名单命令，禁止重定向）" if read_only else "")
        ),
        is_concurrency_safe=False,
    )


# 只读模式白名单：本地查验类命令（快速模式指挥官自有 shell 用）。
# 任何写操作/网络探测/脚本执行都不在列——需要时派对应专家 Agent。
# 注意：sed/awk 不在列（-i 原地写、system() 执行能力无法在命令层排除）。
_READ_ONLY_COMMANDS: frozenset[str] = frozenset({
    # 文件与二进制查验
    "file", "cat", "head", "tail", "strings", "xxd", "od", "hexdump",
    "binwalk", "ls", "find", "stat", "wc", "md5sum", "sha1sum", "sha256sum",
    "sha512sum", "exiftool", "identify", "du", "basename", "dirname",
    "realpath", "readlink", "grep", "egrep", "fgrep", "rg",
    "cut", "sort", "uniq", "tr", "diff", "cmp", "date", "uname", "id",
    "base64", "rev", "seq",
    # 文本处理（取证常要按时间/字段重排日志）
    "awk", "sed", "jq", "column", "nl",
    # 进程与网络快照（HUNT.md 已承诺，此前缺失导致 ps/ss 被拒）
    "ps", "pgrep", "pstree", "top", "lsof", "ss", "netstat", "ip",
    "ifconfig", "route", "arp", "nstat",
    # 日志与登录痕迹
    "journalctl", "dmesg", "last", "lastlog", "lastb", "who", "w", "users",
    "utmpdump", "ausearch", "aureport",
    # 系统/存储只读视图（mount/hostname 不列入：带参数即改状态）
    "df", "lsblk", "lsmod", "free", "uptime",
    "getcap", "getenforce", "aa-status", "sestatus",
    # 流量取证（-r 读包；被动抓包同属只读观察）
    "tcpdump", "tshark", "capinfos", "editcap",
    # 命令探测
    "which", "command", "type", "whereis",
})
_READ_ONLY_OUTPUT_REDIRECT = re.compile(r"(?:^|[^<>])>{1,2}|<")

# 只读模式允许的「无副作用重定向」：2>&1 合并 stderr、>/dev/null 丢弃输出。
# 这些不写文件，是探针类命令的常规写法；此前一律拦截，导致
# `ls -l /usr/bin/ssh 2>&1` 这类无害命令也被拒。
# 只读模式下的变更参数：命令本身可读，但带这些参数就会改状态。
# sed/awk/ip/find 等进白名单是为了 IR 取证（重排日志、看路由表），
# 必须把「就地写/执行外部命令/改配置」的用法单独挡住。
_READ_ONLY_MUTATIONS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bsed\b[^|;&]*\s(?:-i\b|--in-place|-i\S)"),
     "sed 就地修改文件属写操作"),
    (re.compile(r"\bawk\b[^|;&]*(?:system\s*\(|\|\s*[\"']|print\s*>|printf\s*>)"),
     "awk 调用外部命令或写文件属执行操作"),
    (re.compile(r"\bfind\b[^|;&]*\s-(?:delete|exec|execdir|ok|okdir|fprint|fprint0|fwrite)\b"),
     "find 的 -delete/-exec 会改写文件系统"),
    (re.compile(r"\bip\b[^|;&]*\s(?:set|add|del|delete|change|replace|flush|attach|detach)\b"),
     "ip 的变更子命令会改网络配置"),
    (re.compile(r"\bifconfig\b[^|;&]*\s(?:up|down|promisc|-promisc|mtu|add|del)\b"),
     "ifconfig 的变更参数会改网卡状态"),
    (re.compile(r"\broute\b[^|;&]*\s(?:add|del|delete|flush)\b"),
     "route 增删会改路由表"),
    (re.compile(r"\barp\b[^|;&]*\s-[ds]\b"),
     "arp -d/-s 会改 ARP 表"),
    (re.compile(r"\bdmesg\b[^|;&]*(?:\s-c\b|\s-C\b|--clear)"),
     "dmesg 清空会丢日志"),
    (re.compile(r"\bjournalctl\b[^|;&]*--vacuum"),
     "journalctl --vacuum 会删日志"),
    (re.compile(r"\b(?:tcpdump|tshark|editcap)\b[^|;&]*\s-w\b"),
     "抓包写文件属写操作"),
    (re.compile(r"\blsof\b[^|;&]*\s-[a-zA-Z]*\s*(?:-k|\+w)\b"),
     "lsof 结束进程/写输出属变更"),
)

_READ_ONLY_HARMLESS_REDIRECT = re.compile(
    r"\d?>>?\s*(?:/dev/null|&\d)|\d>&\d",
)


def _check_read_only_command(command: str) -> str | None:
    """只读校验：返回错误说明文本（拒绝），None 表示放行。

    规则：无重定向/输入重定向/命令替换/分号与 && 串联中的每段命令
    （含管道每段）的首命令必须在白名单内。
    """
    command = command.strip()
    if not command:
        return "命令为空。"
    # 先剥掉无害重定向（2>&1 / >/dev/null）再判是否还有真实写文件/输入重定向
    effective = _READ_ONLY_HARMLESS_REDIRECT.sub(" ", command)
    if _READ_ONLY_OUTPUT_REDIRECT.search(effective) or "`" in command or "$(" in command:
        return (
            "[只读 Shell] 禁止重定向、输入重定向与命令替换。"
            "需要写文件或执行脚本时，请改用 spawn_expert 派对应专家。"
        )
    for pattern, reason in _READ_ONLY_MUTATIONS:
        if pattern.search(effective):
            return (
                f"[只读 Shell] {reason}。只读模式只做观察；"
                "需要变更请走处置通道或 spawn_expert 派对应专家。"
            )
    segments = re.split(r"[;|&]{1,2}", effective)
    for segment in segments:
        segment = segment.strip()
        if not segment:
            continue
        head = segment.split()[0]
        head_base = Path(head).name
        if head_base not in _READ_ONLY_COMMANDS:
            return (
                f"[只读 Shell] 命令 “{head_base}” 不在只读白名单内"
                "（允许：file/cat/strings/xxd/binwalk/grep 等本地查验命令）。"
                "执行类操作请用 spawn_expert 派对应专家。"
            )
    return None


def create_parallel_scoped_shell_tool(
    target: str,
    cwd: str | Path,
    timeout: int,
    registry: ScopeRegistry | None = None,
    *,
    role: str = "",
    artifact_root: str | Path | None = None,
    return_tail: int = 4000,
    max_commands: int = 8,
    judge: Any | None = None,
) -> AllowedFunctionTool:
    """创建可并行执行多条只读命令的受限 Shell 工具。

    与 scoped_shell 共用同一执行体（范围校验 / artifacts 落盘 / 超时 / 取消清理），
    差异点：
    - 先对全部命令做范围校验：任一命令越界则整体拒绝，不启动任何子进程；
    - 互不依赖的命令用 ``asyncio.gather`` 并发执行，各自独立超时与 artifacts 目录；
    - manifest 每条记录 ``tool=parallel_scoped_shell`` 与 ``command_index`` 供审计。

    仅用于互不依赖的只读探测（端口/服务指纹、HTTP 头、目录枚举、file/strings 等）；
    写文件、利用 payload 等有共享状态的命令必须串行使用 scoped_shell。
    """
    workdir = str(Path(cwd).resolve())
    artifacts_root = Path(artifact_root).resolve() if artifact_root is not None else None
    seq_counter = itertools.count(1)
    breaker = ScopedRejectionBreaker()

    async def parallel_scoped_shell(commands: list[str], per_command_timeout: int = 0) -> str:
        """并行执行多条互不依赖的受范围约束的只读命令。

        Args:
            commands: 互不依赖的命令列表（1~{max_commands} 条）；所有网络命令必须
                显式包含授权目标。任一命令越界时整体拒绝，不执行任何命令。
            per_command_timeout: 单条命令超时秒数；0 表示使用工具默认超时。
        """
        if not commands:
            return "<parallel>空命令列表，未执行任何命令</parallel>"
        if len(commands) > max_commands:
            return (
                f"[拒绝] 并行命令数 {len(commands)} 超过上限 {max_commands}，"
                "请拆分成多批执行"
            )
        # 先全量校验：任一越界整体拒绝，确保不启动任何子进程
        for index, cmd in enumerate(commands):
            try:
                _validate_scoped_command(cmd, target, registry)
            except PermissionError as exc:
                hint = breaker.record(str(exc))
                raise PermissionError(f"{exc}{hint}") from None
        # 灰区裁决同样整批预判：任一 deny 则整批拒绝（与静态校验语义一致，
        # 避免"部分命令已执行、部分被拒"的半成品状态）。
        if judge is not None:
            for cmd in commands:
                await _judge_before_exec(
                    cmd, tool_name="parallel_scoped_shell", workdir=workdir, judge=judge,
                )
        # 单条超时不高于工具级超时，避免一条慢命令把整体拖到工具超时
        effective_timeout = per_command_timeout if per_command_timeout > 0 else timeout
        per_timeout = min(int(effective_timeout), int(timeout))
        results = await asyncio.gather(
            *[
                _run_scoped_command(
                    cmd,
                    target=target,
                    workdir=workdir,
                    timeout=per_timeout,
                    registry=registry,
                    role=role,
                    artifacts_root=artifacts_root,
                    return_tail=return_tail,
                    seq=next(seq_counter),
                    tool_name="parallel_scoped_shell",
                    command_index=index,
                )
                for index, cmd in enumerate(commands)
            ],
            return_exceptions=True,
        )
        blocks: list[str] = []
        executed_any = False
        for index, (cmd, result) in enumerate(zip(commands, results)):
            if isinstance(result, Exception):
                hint = ""
                if isinstance(result, PermissionError):
                    hint = breaker.record(str(result))
                blocks.append(
                    f"\n<cmd-{index} command={cmd[:120]!r}>\n"
                    f"<error>{type(result).__name__}: {result}{hint}</error>\n"
                    f"</cmd-{index}>"
                )
            else:
                executed_any = True
                blocks.append(
                    f"\n<cmd-{index} command={cmd[:120]!r}>\n{result}\n</cmd-{index}>"
                )
        if executed_any:
            breaker.reset()
        return "<parallel>" + "".join(blocks) + "\n</parallel>"

    return AllowedFunctionTool(
        parallel_scoped_shell,
        name="parallel_scoped_shell",
        description=(
            "并行执行多条互不依赖的只读命令（先全量范围校验，任一越界整体拒绝），"
            "返回按 <cmd-N> 分节的合并结果；写文件/利用类命令请使用 scoped_shell 串行执行。"
        ),
        is_concurrency_safe=False,
    )


async def _stream_to_artifact(
    proc: asyncio.subprocess.Process,
    stdout_path: Path,
    stderr_path: Path,
    tail_bytes: int,
) -> tuple[int, int, str, str, str, str]:
    """把子进程 stdout/stderr 流式写入文件，返回 (out_size, err_size,
    out_tail_text, err_tail_text, out_sha256, err_sha256)。

    边写边维护 SHA-256 与有限尾部，避免把完整输出加载进内存。
    """
    out_hasher = hashlib.sha256()
    err_hasher = hashlib.sha256()
    out_tail = bytearray()
    err_tail = bytearray()
    out_size = 0
    err_size = 0

    async def _drain(stream, handle, hasher, tail, size_holder: list[int]) -> None:
        while True:
            chunk = await stream.read(65536)
            if not chunk:
                break
            handle.write(chunk)
            hasher.update(chunk)
            size_holder[0] += len(chunk)
            tail.extend(chunk)
            if len(tail) > tail_bytes:
                del tail[: len(tail) - tail_bytes]

    with stdout_path.open("wb") as out_f, stderr_path.open("wb") as err_f:
        size_out: list[int] = [0]
        size_err: list[int] = [0]
        tasks = [
            asyncio.create_task(_drain(proc.stdout, out_f, out_hasher, out_tail, size_out)),
            asyncio.create_task(_drain(proc.stderr, err_f, err_hasher, err_tail, size_err)),
        ]
        await asyncio.gather(*tasks)
    return (
        size_out[0],
        size_err[0],
        bytes(out_tail).decode("utf-8", errors="replace"),
        bytes(err_tail).decode("utf-8", errors="replace"),
        out_hasher.hexdigest(),
        err_hasher.hexdigest(),
    )


def _append_manifest(artifacts_root: Path, entry: dict[str, Any]) -> None:
    """向 artifacts/manifest.jsonl 追加一条记录（原子追加）。"""
    manifest_path = artifacts_root / "artifacts" / "manifest.jsonl"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with manifest_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass  # manifest 写入失败不阻断工具执行


# ────────────────────────────────────────────────────────────────
# 独立验证执行器（验证闭环）
# ────────────────────────────────────────────────────────────────

async def run_verification_command(
    command: str,
    target: str,
    *,
    registry: ScopeRegistry | None = None,
    timeout: int = 45,
    workdir: str | None = None,
) -> dict[str, Any]:
    """独立重放验证命令：复用 scoped_shell 全部命令闸门，返回结构化结果。

    与专家 shell 的差异：不产生 artifacts/文本包装，供 verify_findings
    做指纹比对。命令来自已审批攻击阶段的 PoC，走同一 IP 白名单与
    破坏性命令拦截（授权边界不因验证而放宽）。
    """
    result: dict[str, Any] = {
        "command": command, "returncode": None, "stdout": "",
        "stderr": "", "timed_out": False, "error": "",
    }
    try:
        _validate_scoped_command(command, target, registry)
    except (ValueError, PermissionError) as exc:
        result["error"] = f"命令未通过范围校验: {exc}"
        return result
    try:
        proc = await asyncio.create_subprocess_shell(
            command,
            cwd=workdir,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            os.killpg(proc.pid, signal.SIGKILL)
            await proc.wait()
            result["timed_out"] = True
            return result
        result["returncode"] = proc.returncode
        result["stdout"] = stdout.decode("utf-8", errors="replace")[-20000:]
        result["stderr"] = stderr.decode("utf-8", errors="replace")[-6000:]
    except OSError as exc:
        result["error"] = str(exc)
    return result
