""" Web API FastAPI SSE — 多会话并行架构 """
from __future__ import annotations

import asyncio
import httpx
import json
import sqlite3
import logging
import os
import re
import shutil
import shutil
import sys
import subprocess
import time
import uuid
from datetime import datetime
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_PROJECT_ROOT = Path(__file__).resolve().parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from fastapi import FastAPI, File, HTTPException, Request, UploadFile, Depends, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.base import BaseHTTPMiddleware

from core.version import get_version, user_agent, user_agent_compat
from core.auth import (
    get_current_user,
    create_user,
    verify_password,
    create_access_token,
    decode_access_token,
    get_user_by_username,
    get_user_by_id,
    mark_onboarded,
    update_user_profile,
    change_own_password,
    list_users,
    reset_user_password,
    delete_user,
    PasswordReset,
    UserCreate,
    UserLogin,
    TokenResponse,
)

from main import release_mission_runtime, run_mission
from core.config import RuntimeConfig
from core.resident import ResidentRegistry
from core.session_runner import SessionRunner
from core.workspace_service import get_workspace_service, WorkspaceCapacityError
from core.TaskState import MissionStore, infer_exploitation_approval_status
from LLM.model import create_model, set_usage_context
from agentscope.message import UserMsg
from agentscope.state import AgentState
from agent.Orchestrator import create_orchestrator_agent
from agent.Captain import create_fast_captain_agent
from Tools.tooling import (
    interrupt_agent_tasks,
    run_interruptible_agent_reply,
)
from types import SimpleNamespace
from core.api_workspace import (
    list_artifacts as _list_workspace_artifacts,
    read_artifact_text as _read_artifact_text,
    resolve_artifact_path as _resolve_artifact_path,
    workspace_summary as _workspace_summary,
)
from Tools.tooling import (
    interrupt_agent_tasks,
)
import core.session_store as session_store
import core.persistence_service as ps
import core.retention as retention
from core.session_events import (
    message_operation as _event_persistence_operation,
    session_create_operation,
    session_update_operation,
    target_info_operation,
)
from integrations.agentscope_service import (
    agentscope_app,
    agentscope_lifespan,
    control_router as agentscope_control_router,
)
from integrations.agentscope_service.account_events import publish_account_event
from integrations.antsword_service import get_antsword_service
from Tools.KnowledgeBase import get_rag_service
from core.TaskState import infer_exploitation_approval_status
from Tools.tool_catalog import get_tool_catalog, python_environment_snapshot
from Tools.target import normalize_target
from core.intel_config import (
    delete_intel_key,
    get_intel_keys,
    intel_keys_brief as intel_keys_brief_for,
    set_intel_key,
)
from Tools.AssetIntel import IntelError, intel_search
from core.model_registry import (
    ModelRegistryError,
    active_llm_providers,
    add_provider_model,
    create_embedding_config,
    create_llm_provider,
    delete_embedding_config,
    delete_llm_provider,
    delete_provider_model,
    fetch_provider_models,
    get_embedding_config,
    get_llm_provider,
    list_embedding_configs,
    list_llm_providers,
    provider_catalog,
    update_embedding_config,
    update_llm_provider,
    update_provider_model,
)
from core.model_bindings import (
    AGENT_MODEL_ROLES,
    INTENSITIES,
    ROLE_LABELS,
    clear_agent_model_binding,
    get_agent_model_bindings,
    set_agent_model_binding,
)

logger = logging.getLogger(__name__)
# uvicorn 只给自己的 logger 装 handler；本模块的 logger.info（janitor、保留策略、
# 启动收敛）此前全部落在 root 的 lastResort 阈值之下被丢弃，运维看不见清理动作。
# 只处理本模块：有 handler 就不重复装，propagate=False 防重复输出。
if not logger.handlers:
    _app_log_handler = logging.StreamHandler()
    _app_log_handler.setFormatter(logging.Formatter(
        "%(asctime)s | %(levelname)s | %(name)s - %(message)s",
    ))
    logger.addHandler(_app_log_handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False

# ── SessionContext 与会话注册表 ──

@dataclass
class SessionContext:
    session_id: str
    user_id: int
    input_queue: asyncio.Queue
    task: asyncio.Task | None = None
    subscribers: set[asyncio.Queue] = field(default_factory=set)
    stream_buffers: dict[str, str] = field(default_factory=dict)
    # stream key → 稳定 block id。必须跨 start/delta/end 传递，历史恢复时
    # 才不会把同一 Agent 的多次推理合并覆盖成一条。
    stream_blocks: dict[str, str] = field(default_factory=dict)
    stream_counter: int = 0
    # 旧 WebUI 通道的未完成流快照写入节流状态。模型可能按单个字符返回，
    # 不能让每个 delta 都重新打开 SQLite、覆盖完整正文并提交事务。
    stream_snapshot_writes: dict[str, tuple[float, int]] = field(default_factory=dict)
    tool_buffers: dict[str, dict[str, Any]] = field(default_factory=dict)
    # SSE 审批事件发出后，SQLite 投影可能仍在异步写入队列中。实时决策必须
    # 以此内存态为准，不能等待 pending_approval 已经落盘。
    pending_approval_request: dict[str, Any] | None = None
    approval_decision_submitted: bool = False
    agent_tasks: set[asyncio.Task[Any]] = field(default_factory=set)
    # 运行时追加指令状态（非审批用户消息 → 中断 Agent → 注入后恢复）
    steering_state: dict[str, Any] = field(
        default_factory=lambda: {"pending": None, "processed": False, "queue": []},
    )
    # 用户已点击停止：AgentScope 可能吞掉 CancelledError 使 run_mission 正常返回，
    # 此标记确保 _run_and_cleanup 终态强制收敛为 cancelled 而非 failed。
    cancel_requested: bool = False
    deleting: bool = False
    sse_resyncs: int = 0
    # 上一条已处理的用户消息内容（P4：忽略前端双击等产生的连续重复指令）
    last_user_content: str = ""
    # 终态后追问（QA）任务：会话结束后仍可继续对话，任务期间拒绝并发追问
    qa_task: asyncio.Task | None = None

# 活跃会话注册表：session_id → SessionContext
_active_sessions: dict[str, SessionContext] = {}
# 终态会话轻量上下文：SSE 订阅心跳与复盘问答（QA）共用；任务资源已在
# _run_and_cleanup 全部回收，ctx 仅承载事件订阅与问答输出。上限淘汰最早。
_terminal_contexts: dict[str, SessionContext] = {}
_TERMINAL_CTX_LIMIT = 300
_sessions_dir = _PROJECT_ROOT / ".TaskMemory" / "sessions"
_sessions_dir.mkdir(parents=True, exist_ok=True)

# ── 常驻会话（SessionRunner）──────────────────────────────
# 任务结束后容器不立即释放：下一条消息直接复用已物化的专家与工作区，省掉
# 2~5 秒冷启动。idle 超过 TTL 由 workspace janitor 统一回收（先快照已在
# run_mission 收尾完成）。LINGSHU_SESSION_RESIDENT=0 可退回一次性行为。
_RESIDENT_SESSIONS = os.getenv("LINGSHU_SESSION_RESIDENT", "1").strip() != "0"
try:
    _RESIDENT_TTL_SECONDS = float(os.getenv("LINGSHU_SESSION_IDLE_TTL_SECONDS", "1800"))
    _RESIDENT_MAX = max(8, int(os.getenv("LINGSHU_SESSION_RESIDENT_MAX", "64")))
except ValueError:  # 配错不该阻止服务启动
    _RESIDENT_TTL_SECONDS = 1800.0
    _RESIDENT_MAX = 64
_resident = ResidentRegistry()

_STREAM_BUFFER_MAX_CHARS = max(
    16_384, int(os.getenv("LINGSHU_STREAM_BUFFER_MAX_CHARS", "1048576")),
)
_TOOL_ARGS_MAX_CHARS = max(
    4096, int(os.getenv("LINGSHU_TOOL_ARGS_MAX_CHARS", "262144")),
)
_SSE_SUBSCRIBER_QUEUE_SIZE = max(
    32, int(os.getenv("LINGSHU_SSE_SUBSCRIBER_QUEUE_SIZE", "512")),
)


def _publish_session_event(ctx: SessionContext, event: dict[str, Any]) -> None:
    """Bound per-browser backlog; a slow client must resync from SQLite."""
    for subscriber in tuple(ctx.subscribers):
        try:
            subscriber.put_nowait(event.copy())
            continue
        except asyncio.QueueFull:
            pass
        while True:
            try:
                subscriber.get_nowait()
            except asyncio.QueueEmpty:
                break
        ctx.sse_resyncs += 1
        subscriber.put_nowait({
            "type": "resync_required",
            "session_id": ctx.session_id,
            "reason": "slow_subscriber",
        })
        if not subscriber.full():
            subscriber.put_nowait(event.copy())

# 用户并发上限
MAX_CONCURRENT_SESSIONS_PER_USER = 5
_session_creation_lock = asyncio.Lock()
# 浏览器双击、网络重试等会在极短时间内发送相同创建请求。前端有加载锁，
# 此处再做服务端幂等兜底，避免并发下创建多条相同会话。
_recent_session_creations: dict[tuple[Any, ...], tuple[float, str]] = {}
_DUPLICATE_SESSION_WINDOW_SECONDS = 12.0

# ── 旧端点兼容路径常量 ──
_mission_store_path = _PROJECT_ROOT / ".TaskMemory" / "current_mission.json"
_long_memory_path = _PROJECT_ROOT / ".LongMemory" / "agentic_memory.json"
_upload_dir = _PROJECT_ROOT / "WorkDir" / "uploads"
_upload_dir.mkdir(parents=True, exist_ok=True)
_reports_dir = _PROJECT_ROOT / ".Reports"
# PDF 按需渲染的并发锁（按 session_id 去重，防止重复渲染同一报告）
_report_render_locks: dict[str, asyncio.Lock] = {}
_reports_dir.mkdir(parents=True, exist_ok=True)
_workspace_janitor_task: asyncio.Task[None] | None = None
_background_tasks: set[asyncio.Task[Any]] = set()


def _spawn_background(coro, *, name: str) -> asyncio.Task[Any]:
    task = asyncio.create_task(coro, name=name)
    _background_tasks.add(task)
    def completed(done: asyncio.Task[Any]) -> None:
        _background_tasks.discard(done)
        if done.cancelled():
            return
        error = done.exception()
        if error is not None:
            logger.error(
                "后台任务 %s 异常: %s", done.get_name(), error,
                exc_info=(type(error), error, error.__traceback__),
            )
    task.add_done_callback(completed)
    return task


def _protected_upload_paths() -> set[Path]:
    protected: set[Path] = set()
    upload_root = _upload_dir.resolve()
    for value in session_store.list_session_targets():
        try:
            candidate = Path(value).resolve()
        except (OSError, ValueError):
            continue
        if candidate == upload_root or upload_root in candidate.parents:
            protected.add(candidate)
    return protected


def _settled_status(mission: Any) -> str:
    """容器释放后会话的运行态：终态阶段归位，非终态归 interrupted。"""
    phase = getattr(mission, "phase", "")
    phase = getattr(phase, "value", phase)
    if phase in {"completed", "failed", "cancelled"}:
        return str(phase)
    return "interrupted"


async def _recycle_resident_entry(entry) -> None:
    """TTL 到期回收一个常驻会话：关 MCP 会话、释放工作区、清引用。

    先把自己从表里摘掉（sweep/trim 已摘过，这里幂等）：直接调用方忘记摘
    时会留下一个已释放的条目，下一回合会拿它去 begin_turn。
    """
    _resident.pop(entry.session_id)
    try:
        await release_mission_runtime(entry.runner.runtime)
    except Exception:  # noqa: BLE001 - 单个会话失败不阻断整轮回收
        logger.exception("常驻容器释放失败: %s", entry.session_id)
    try:
        service = get_workspace_service()
        await service.unpin(entry.user_id, entry.session_id)
        await service.close_one(entry.user_id, entry.session_id)
    except Exception:  # noqa: BLE001
        logger.exception("常驻会话工作区关闭失败: %s", entry.session_id)
    # 容器没了，运行态回到终态：idle 不是终态，不收敛的话工作区保留策略
    # 永远不会清理它（这是 idle 投影必须成对完成的另一半）。
    mission = getattr(entry.runner.runtime, "mission", None)
    if mission is not None:
        try:
            await asyncio.to_thread(
                session_store.update_session,
                entry.session_id,
                status=_settled_status(mission),
            )
        except Exception:  # noqa: BLE001
            logger.exception("常驻会话终态收敛失败: %s", entry.session_id)
    logger.info(
        "常驻会话回收: %s（空闲 TTL %.0fs）",
        entry.session_id, entry.runner.idle_ttl_seconds,
    )


async def _workspace_janitor_loop() -> None:
    interval = max(
        30.0,
        float(os.getenv("LINGSHU_WORKSPACE_JANITOR_INTERVAL_SECONDS", "300")),
    )
    service = get_workspace_service()
    # 保留策略扫描比 janitor 贵（要 stat 全部会话目录），单独节流；
    # 首次循环立即跑一次，让积压的长尾数据在启动后就被清掉。
    retention_cfg = retention.RetentionConfig.from_env()
    last_retention = 0.0
    while True:
        try:
            # 常驻会话 TTL 回收：先于 workspace janitor，刚释放的工作区在
            # 同一轮里就不再受 pin 保护。条目超上限时按最久未用淘汰。
            for entry in _resident.sweep():
                await _recycle_resident_entry(entry)
            for entry in _resident.trim(_RESIDENT_MAX):
                logger.info("常驻会话超过上限，淘汰最久未用: %s", entry.session_id)
                await _recycle_resident_entry(entry)
            protected = await asyncio.to_thread(_protected_upload_paths)
            result = await service.run_janitor(
                upload_root=_upload_dir,
                protected_uploads=protected,
            )
            if result["closed_workspaces"] or result["removed_files"] or result["failures"]:
                logger.info("Workspace janitor 完成: %s", result)
            if (
                retention_cfg.enabled
                and time.monotonic() - last_retention >= retention_cfg.interval_seconds
            ):
                last_retention = time.monotonic()
                report = await asyncio.to_thread(
                    retention.prune_session_workspaces,
                    service.root,
                    config=retention_cfg,
                    active_session_ids=set(_active_sessions),
                )
                if report.staged or report.failures:
                    logger.info("任务工作区保留策略: %s", report.to_dict())
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Workspace janitor 执行失败")
        await asyncio.sleep(interval)


# ── 旧版全局 SSE（deprecated，保留兼容） ──
_event_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=5000)
_mission_lock = asyncio.Lock()
_current_task: asyncio.Task[Any] | None = None


def _push_event(event_type: str, **payload: Any) -> None:
    """[deprecated] 旧版全局事件推送，仅供旧端点兼容。"""
    data = {"type": event_type, **payload}
    try:
        _event_queue.put_nowait(data)
    except asyncio.QueueFull:
        pass


async def _event_generator():
    """[deprecated] 旧版全局事件生成器，仅供旧端点兼容。"""
    while True:
        try:
            event = await asyncio.wait_for(_event_queue.get(), timeout=15.0)
            yield f"data: {json.dumps(event, ensure_ascii=False)}\n\n"
        except asyncio.TimeoutError:
            yield ": heartbeat\n\n"


async def _flush_persistence() -> None:
    """等待此前排队的持久化操作完成，用于报告、删除和关闭边界。"""
    await ps.flush_persistence()


async def _write_session_message(
    session_id: str,
    role: str,
    content: str,
    event_type: str = "message",
    agent_name: str = "",
) -> int:
    operation = _event_persistence_operation(
        session_id,
        event_type,
        {"agent": agent_name, "_content_override": content},
        role=role,
    )
    if operation is None:
        raise ValueError(f"不支持持久化的事件类型: {event_type}")
    results = await ps.submit([operation], wait=True)
    return int((results or [0])[0] or 0)


# ── Session-aware 事件回调工厂 ──

def _make_session_callback(session_id: str, ctx: SessionContext):
    """为指定会话创建事件回调闭包，同时推送 SSE 和持久化到 DB。

    内置 Agent 流式全文缓冲：
    text_delta/thinking_delta 负责累积，text_end/thinking_end 自动将
    完整文本注入 payload["full_text"]，持久化时以一条 text_end 替代
    数百条 delta，大幅减少 DB 写次数，同时保证刷新后 Agent 日志面板
    可完整回放。

    text_start/thinking_start 也一并持久化（无 content），用于历史恢复
    时在 Agent 日志面板创建气泡入口。
    """
    def callback(event_type: str, **payload: Any) -> None:
        if ctx.deleting:
            return
        stream_key = ""
        persistence_operations: list[dict] = []
        # 全文缓冲：text_delta / thinking_delta → 累积
        if event_type in ("text_delta", "thinking_delta"):
            agent = payload.get("agent", "")
            stream_key = f"{event_type.removesuffix('_delta')}:{agent}"
            block_id = ctx.stream_blocks.get(stream_key)
            if block_id:
                payload["block_id"] = block_id
            delta = str(payload.get("delta") or payload.get("content") or "")
            # Docker 版风格的原地字符串累加：命中 CPython 的 unicode 原地
            # 扩容优化，每 delta 成本 O(delta)，避免列表 + 全量 join。
            current = ctx.stream_buffers.get(stream_key, "")
            remaining = max(0, _STREAM_BUFFER_MAX_CHARS - len(current))
            if remaining:
                ctx.stream_buffers[stream_key] = current + delta[:remaining]
            if block_id:
                now = time.monotonic()
                full_text = ctx.stream_buffers.get(stream_key, "")
                last_write, last_size = ctx.stream_snapshot_writes.get(
                    stream_key, (0.0, 0),
                )
                # 与 Agent Service 历史镜像保持相同策略：最多约每 200ms
                # 写一次；大块输出累计 512 字符时提前落盘。首个非空
                # delta 会立即写入，崩溃恢复能力不受影响。
                if (
                    now - last_write >= 0.2
                    or len(full_text) - last_size >= 512
                ):
                    persistence_operations.append({
                        "type": "snapshot_upsert",
                        "session_id": session_id,
                        "reply_id": "",
                        "block_id": block_id,
                        "agent_name": agent,
                        "stream_type": event_type.removesuffix("_delta"),
                        "content": full_text,
                    })
                    ctx.stream_snapshot_writes[stream_key] = (now, len(full_text))
        # 全文终结：text_end → 注入 full_text 并清除缓冲区
        elif event_type in ("text_end", "thinking_end"):
            agent = payload.get("agent", "")
            stream_key = f"{event_type.removesuffix('_end')}:{agent}"
            block_id = ctx.stream_blocks.pop(stream_key, "")
            if block_id:
                payload["block_id"] = block_id
                persistence_operations.append({
                    "type": "snapshot_delete",
                    "session_id": session_id,
                    "block_id": block_id,
                })
            full = ctx.stream_buffers.pop(stream_key, "")
            if full:
                payload["full_text"] = full
            # 也推到 SSE（前端依靠 SSE 拿到含 full_text 的 text_end）
            # 注意：persist 由下面的 _persist_event 调用负责，不依赖 SSE
        # start 时清旧缓冲（防止上一条异常截断后残留）
        elif event_type in ("text_start", "thinking_start"):
            agent = payload.get("agent", "")
            stream_key = f"{event_type.removesuffix('_start')}:{agent}"
            # 若上一个块异常中断，保留其已持久化快照并新开一条记录。
            ctx.stream_counter += 1
            block_id = f"{stream_key}:{ctx.stream_counter}"
            ctx.stream_blocks[stream_key] = block_id
            ctx.stream_buffers[stream_key] = ""
            ctx.stream_snapshot_writes.pop(stream_key, None)
            payload["block_id"] = block_id

        # 工具参数按调用 ID 累积，结束时一次性持久化完整快照。
        if event_type == "tool_call_start":
            tool_call_id = payload.get("tool_call_id", "")
            if tool_call_id:
                ctx.tool_buffers[tool_call_id] = {
                    "agent": payload.get("agent", ""),
                    "tool_name": payload.get("tool_name", ""),
                    "full_args_parts": [],
                    "full_args_size": 0,
                    "output": "",
                }
        elif event_type == "tool_call_delta":
            tool_call_id = payload.get("tool_call_id", "")
            if tool_call_id:
                tool = ctx.tool_buffers.setdefault(tool_call_id, {
                    "agent": payload.get("agent", ""),
                    "tool_name": "",
                    "full_args_parts": [],
                    "full_args_size": 0,
                    "output": "",
                })
                delta = str(payload.get("delta") or "")
                size = int(tool.get("full_args_size") or 0)
                remaining = max(0, _TOOL_ARGS_MAX_CHARS - size)
                if remaining:
                    chunk = delta[:remaining]
                    tool.setdefault("full_args_parts", []).append(chunk)
                    tool["full_args_size"] = size + len(chunk)
        elif event_type == "tool_call_end":
            tool_call_id = payload.get("tool_call_id", "")
            tool = ctx.tool_buffers.pop(tool_call_id, None)
            if tool:
                payload["full_args"] = "".join(tool.get("full_args_parts", []))
                if not payload.get("tool_name"):
                    payload["tool_name"] = tool.get("tool_name", "")
            # 部分 ToolCallEndEvent 不携带输出；保留空字符串以稳定前端结构。
            payload["output"] = payload.get("output", "") or (tool or {}).get("output", "")

        payload["session_id"] = session_id
        # 实时路径只提交结构化操作；队列满载时由 writer 异步背压，绝不
        # 回退到事件循环中的同步 SQLite 写入。
        message_operation = _event_persistence_operation(
            session_id, event_type, payload,
        )
        if message_operation is not None:
            persistence_operations.append(message_operation)
        event = {"type": event_type, **payload}
        # 靶机信息采用扁平增量结构持久化，前端可直接恢复。
        if event_type == "mission_start":
            persistence_operations.append(target_info_operation(session_id, {
                "target": payload.get("target", ""),
                "goal": payload.get("goal", ""),
                "phase": "planning",
                "exploitation_approved": False,
                "exploitation_approval_status": "not_requested",
            }))
            publish_account_event(
                ctx.user_id, "account_session_started",
                session_id=session_id,
            )
        elif event_type == "target_info":
            persistence_operations.append(target_info_operation(session_id, {
                key: value for key, value in payload.items()
                if key not in {"session_id", "agent", "type"}
            }))
        elif event_type == "phase_change":
            persistence_operations.extend([
                target_info_operation(session_id, {"phase": payload.get("phase", "")}),
                session_update_operation(session_id, phase=payload.get("phase", "")),
            ])
            publish_account_event(
                ctx.user_id,
                "account_phase_change",
                session_id=session_id,
                phase=payload.get("phase", ""),
                previous_phase=payload.get("previous_phase", ""),
                reason=payload.get("reason", ""),
                source_id=str(payload.get("source_id") or ""),
            )
        elif event_type == "session_title":
            title = str(payload.get("title") or "安全测试任务")
            persistence_operations.append(session_update_operation(session_id, title=title))
            publish_account_event(
                ctx.user_id,
                "account_session_title",
                session_id=session_id,
                title=title,
                source_id=str(payload.get("source_id") or ""),
            )
        elif event_type == "flag_found":
            flag = payload.get("flag") or payload.get("content")
            if flag:
                persistence_operations.append(target_info_operation(session_id, {"flag": flag}))
        if event_type in {"mission_end", "mission_cancelled"}:
            publish_account_event(
                ctx.user_id, "account_session_terminal",
                session_id=session_id,
                status=payload.get("status") or (
                    "cancelled" if event_type == "mission_cancelled" else "failed"
                ),
                success=payload.get("success"),
            )
        # 审批状态持久化：approval_required 时保存完整事件数据，approval_resolved 时清除
        if event_type == "approval_required":
            ctx.approval_decision_submitted = False
            ctx.pending_approval_request = dict(payload)
            requested_at = datetime.now().astimezone().isoformat()
            approval_type = str(payload.get("approval_type") or (payload.get("scan_summary") or {}).get("approval_type") or "exploitation")
            if approval_type == "containment":
                # 处置授权不改 exploitation 状态：只登记待审批请求
                persistence_operations.append(session_update_operation(
                    session_id,
                    pending_approval=json.dumps(payload, ensure_ascii=False),
                ))
            else:
                pending_field = "pending_scope_approval" if approval_type == "scope" else "pending_exploitation_approval"
                persistence_operations.append(session_update_operation(
                    session_id,
                    pending_approval=json.dumps(payload, ensure_ascii=False),
                    **{pending_field: json.dumps(payload, ensure_ascii=False)},
                    **({
                        "scope_approval_status": "pending",
                        "scope_approval_decision": "",
                        "scope_approval_requested_at": requested_at,
                        "scope_approval_resolved_at": "",
                    } if approval_type == "scope" else {
                        "approval_status": "pending",
                        "approval_decision": "",
                        "approval_requested_at": requested_at,
                        "approval_resolved_at": "",
                    }),
                ))
                if approval_type == "scope":
                    persistence_operations.append(target_info_operation(session_id, {
                        "scope_approval_status": "pending",
                        "scope_approval_request": payload.get("scan_summary", {}).get("scope_request", {}),
                    }))
                else:
                    persistence_operations.append(target_info_operation(session_id, {
                        "exploitation_approval_status": "pending",
                        "exploitation_approval_decision": "",
                        "exploitation_approval_requested_at": requested_at,
                        "exploitation_approval_resolved_at": "",
                    }))
        elif event_type == "approval_resolved":
            ctx.approval_decision_submitted = True
            ctx.pending_approval_request = None
            decision = str(payload.get("decision") or "").strip()
            approval_status = (
                "approved" if payload.get("approved") else
                "recon_requested" if "补充侦察" in decision else "denied"
            )
            resolved_at = datetime.now().astimezone().isoformat()
            approval_type = str(payload.get("approval_type") or (payload.get("scan_summary") or {}).get("approval_type") or "exploitation")
            if approval_type == "containment":
                persistence_operations.append(session_update_operation(
                    session_id, pending_approval=None,
                ))
            elif approval_type == "scope":
                persistence_operations.append(session_update_operation(
                    session_id, pending_approval=None,
                    pending_scope_approval=None,
                    scope_approval_status="approved" if payload.get("approved") else "denied",
                    scope_approval_decision=decision,
                    scope_approval_resolved_at=resolved_at,
                ))
                persistence_operations.append(target_info_operation(session_id, {
                    "scope_approval_status": "approved" if payload.get("approved") else "denied",
                    "scope_approval_decision": decision,
                }))
            else:
                persistence_operations.append(session_update_operation(
                    session_id, pending_approval=None,
                    pending_exploitation_approval=None,
                    approval_status=approval_status,
                    approval_decision=decision,
                    approval_resolved_at=resolved_at,
                ))
                persistence_operations.append(target_info_operation(session_id, {
                    "exploitation_approved": bool(payload.get("approved")),
                    "exploitation_approval_status": approval_status,
                    "exploitation_approval_decision": decision,
                    "exploitation_approval_resolved_at": resolved_at,
                }))

        if persistence_operations:
            # Docker 版风格：入队批量提交；队列未启动/满载时线程池直写兜底。
            if not ps.queue_persistence_operations(persistence_operations):
                ps.fallback_direct_write(persistence_operations)

        # 每个浏览器连接拥有独立队列，所有订阅者收到完全相同的事件。
        _publish_session_event(ctx, event)

    return callback


def _message_to_event(message: dict) -> dict:
    """将持久化消息转换为 SSE 事件，用于连接建立时补偿。"""
    event_type = (
        "user_message"
        if message.get("role") == "user"
        else message.get("event_type") or "message"
    )
    content = message.get("content", "")
    event: dict[str, Any] = {
        "type": event_type,
        "session_id": message.get("session_id", ""),
        "agent": message.get("agent_name", ""),
        "seq": message.get("seq", 0),
    }
    if event_type in ("text_start", "thinking_start", "text_end", "thinking_end"):
        try:
            event.update(json.loads(content))
        except (json.JSONDecodeError, TypeError):
            # 兼容已落库的旧版本：结束事件 content 直接就是正文。
            if event_type.endswith("_end"):
                event["full_text"] = content
        # 旧记录没有 block_id 时，按持久化序号分块，避免 React 将同一 Agent
        # 的所有历史推理覆盖到最后一条。
        if not event.get("block_id"):
            event["block_id"] = f"legacy:{event_type}:{message.get('seq', 0)}"
    elif event_type == "phase_change":
        event["phase"] = content
    elif event_type in (
        "approval_required", "approval_resolved", "plan_updated", "nss_submit",
        "slab_submit", "expert_joined", "report_ready", "agent_reply_started",
        "agent_reply_finished", "agent_reply_error", "agent_reply_cancelled",
        "tool_result", "tool_result_summary", "mission_end",
    ):
        try:
            event.update(json.loads(content))
        except (json.JSONDecodeError, TypeError):
            # 兼容旧版本落库的 mission_end「状态: xxx」纯文本
            event["content"] = content
    elif event_type in ("tool_call_start", "tool_call_end"):
        try:
            event.update(json.loads(content))
        except (json.JSONDecodeError, TypeError):
            # 兼容旧记录：content 仅保存工具名称。
            event["tool_name"] = content
    elif event_type == "error":
        event["message"] = content
    else:
        event["content"] = content
    return event


async def _session_event_generator(
    session_id: str,
    ctx: SessionContext,
    after_seq: int = 0,
):
    """为单个客户端建立独立订阅，并补偿刷新建连间隙事件。"""
    queue: asyncio.Queue = asyncio.Queue(maxsize=_SSE_SUBSCRIBER_QUEUE_SIZE)
    ctx.subscribers.add(queue)
    # 注册订阅和读取补偿消息之间不 await，不会产生事件丢失窗口。
    catchup = await asyncio.to_thread(
        session_store.get_messages,
        session_id,
        after_seq,
        5000,
    )
    stream_snapshot = [
        (key, full_text, ctx.stream_blocks.get(key, ""))
        for key, full_text in ctx.stream_buffers.items()
    ]
    tool_snapshot = {
        tool_call_id: dict(tool)
        for tool_call_id, tool in ctx.tool_buffers.items()
    }
    try:
        for message in catchup:
            yield f"data: {json.dumps(_message_to_event(message), ensure_ascii=False)}\n\n"
        for key, full_text, block_id in stream_snapshot:
            stream_type, agent = key.split(":", 1)
            snapshot = {
                "type": "stream_snapshot",
                "stream_type": stream_type,
                "agent": agent,
                "block_id": block_id,
                "full_text": full_text,
                "session_id": session_id,
            }
            yield f"data: {json.dumps(snapshot, ensure_ascii=False)}\n\n"
        for tool_call_id, tool in tool_snapshot.items():
            snapshot = {
                "type": "tool_call_snapshot",
                "tool_call_id": tool_call_id,
                "tool_name": tool.get("tool_name", ""),
                "agent": tool.get("agent", ""),
                "full_args": "".join(tool.get("full_args_parts", [])),
                "session_id": session_id,
            }
            yield f"data: {json.dumps(snapshot, ensure_ascii=False)}\n\n"
        while True:
            try:
                event = await asyncio.wait_for(queue.get(), timeout=15.0)
                yield f"data: {json.dumps(event, ensure_ascii=False)}\n\n"
            except asyncio.TimeoutError:
                yield ": heartbeat\n\n"
    finally:
        ctx.subscribers.discard(queue)


# ── 会话归属验证辅助函数 ──

async def _verify_session_owner(session_id: str, user_id: int) -> dict:
    """验证会话归属权，返回会话信息或抛出 404。"""
    session_info = await asyncio.to_thread(session_store.get_session, session_id)
    if session_info is None or session_info["user_id"] != user_id:
        raise HTTPException(status_code=404, detail="会话不存在")
    return session_info


def _attach_model_metadata(
    session: dict,
    runtime: RuntimeConfig | None = None,
) -> None:
    """为会话补充前端可直接展示的模型信息。

    v2 语义：session.model 存具体模型名（空表示使用配置默认模型）；
    旧会话的 Low/Min/Max 值原样展示，不再经 config.model_name 映射。
    """
    del runtime
    stored_model = str(session.get("model") or "").strip()
    session["model_level"] = stored_model or "默认模型"
    session["model_name"] = stored_model or "默认模型"
    session["thinking_intensity"] = str(
        session.get("thinking_intensity") or "medium",
    )



# ── 长期记忆保存辅助函数 ──

def _save_long_term_memory(session_id, target, goal, phase, success, flag, summary):
    """保存任务到长期记忆。"""
    try:
        from Tools.AgenticMemory import save_mission
        save_mission(
            target=target,
            goal=goal,
            plan=summary,
            attack_chain=[],
            success=success or False,
            summary=summary,
            flag=flag or "",
        )
    except Exception:
        pass


def _index_mission_assets(session_id: str) -> None:
    """把该会话的 mission 快照写入跨任务资产索引（幂等；失败不阻断收尾）。

    标准模式已在 Orchestrator 收尾时索引过一次；这里补快速模式与
    CLI→API 的缺口，重复 upsert 无副作用。
    """
    try:
        session_file = _sessions_dir / f"{session_id}.json"
        if not session_file.is_file():
            return
        from core.asset_index import index_mission

        index_mission(session_id, json.loads(session_file.read_text(encoding="utf-8")))
    except Exception:  # noqa: BLE001 — 索引增强能力，失败只记日志
        logger.debug("跨任务资产索引失败: %s", session_id, exc_info=True)




# ── 运行并清理 ──

def _remember_resident(
    session_id: str,
    ctx: SessionContext,
    runtime_sink: dict[str, Any],
    runner: SessionRunner | None,
) -> SessionRunner | None:
    """把本回合的容器收回常驻表；无容器（未开常驻/提前返回）时返回 None。"""
    if not _RESIDENT_SESSIONS:
        return None
    runtime = runtime_sink.get("runtime")
    if runtime is None:
        # 本回合没有真正执行（终态早返回等）：把原容器按原样放回，别让它
        # 停在 active 状态——否则永远不会被 TTL 回收。
        if runner is not None:
            try:
                runner.end_turn()
            except RuntimeError:
                return None
            _resident.put(session_id, runner, user_id=ctx.user_id)
        return runner
    if runner is None or runner.runtime is not runtime:
        # 首回合，或复用判定失败后被替换成了新容器：重开一个 runner。
        runner = SessionRunner(
            runtime=runtime, idle_ttl_seconds=_RESIDENT_TTL_SECONDS,
        )
        try:
            runner.begin_turn()
        except RuntimeError:
            return None
    try:
        runner.end_turn()
    except RuntimeError:
        return None
    _resident.put(session_id, runner, user_id=ctx.user_id)
    logger.info(
        "会话转入常驻: %s turns=%d experts=%s",
        session_id, runner.runtime.turns, sorted(runner.runtime.experts),
    )
    return runner


async def _release_session_resources(
    session_id: str,
    user_id: int | None,
    runtime: Any | None = None,
) -> None:
    """释放常驻容器与工作区（回收/异常/删除会话共用）。

    runtime 参数用于"本回合刚建好但没来得及入表"的容器（sink 在异常路径下
    只在这个局部变量里）；否则回退到注册表里的条目。
    """
    entry = _resident.pop(session_id)
    if runtime is None and entry is not None:
        runtime = entry.runner.runtime
    if runtime is not None:
        try:
            await release_mission_runtime(runtime)
        except Exception:  # noqa: BLE001
            logger.exception("释放常驻容器失败: %s", session_id)
    try:
        service = get_workspace_service()
        await service.unpin(user_id, session_id)
        await service.close_one(user_id, session_id)
    except Exception:  # noqa: BLE001
        logger.exception("关闭会话工作区失败: %s", session_id)


async def _run_and_cleanup(session_id: str, ctx: SessionContext, target: str, goal: str,
                           model_ver: str, provider: str, callback, initial_context: str | None = None,
                           thinking_intensity: str = "medium",
                           nss_context: dict | None = None, slab_context: dict | None = None, resume: bool = False,
                           continuation: bool = False,
                           restored_agent_state: Any | None = None,
                           qwen_tool_call_mode: str | None = None,
                           authorized_target: str | None = None,
                           run_mode: str = "standard",
                           fast_summary: bool = True,
                           token_soft_budget: int = 0,
                           mission_mode: str = "",
                           auto_scope_expand: bool = False,
                           c2_approved: bool = False,
                           containment_approved: bool | None = None,
                           root_privilege_approved: bool = False,
                           target_auth: dict | None = None):
    """运行任务并处理清理逻辑。"""
    status_val = "failed"
    phase = "initializing"
    summary = ""
    flag = None
    success = None
    mission_state = None
    mission_end_sent = False
    # 常驻复用：上回合保留的容器直接拿来跑。keep_runtime 同时打开，释放动作
    # 交给 TTL 回收；本回合异常时立即释放，避免留下无人持有的半开容器。
    resident_entry = _resident.get(session_id) if _RESIDENT_SESSIONS else None
    turn_runner = resident_entry.runner if resident_entry is not None else None
    existing_runtime = None
    if turn_runner is not None:
        try:
            turn_runner.begin_turn()
            existing_runtime = turn_runner.runtime
        except RuntimeError:
            # 状态不允许开回合（已回收/仍在跑）：丢弃旧容器，按磁盘重建。
            _resident.pop(session_id)
            turn_runner = None
    runtime_sink: dict[str, Any] = {}
    turn_completed = False
    resident_kept = False
    try:
        mission_state = await run_mission(
            target=target, goal=goal, model_ver=model_ver,
            # model 字段历史形态兼容：思考级别（Low/Min/Max，workbench/旧
            # 会话落库值）不能直接作为模型名下发 API；级别场景由工厂按
            # 供应商配置的默认模型执行。
            model_name=model_ver if model_ver and model_ver not in {"Low", "Min", "Max"} else None,
            thinking_intensity=thinking_intensity,
            provider=provider, event_callback=callback,
            qwen_tool_call_mode=qwen_tool_call_mode,
            session_id=session_id, input_queue=ctx.input_queue,
            initial_context=initial_context,
            agent_tasks=ctx.agent_tasks,
            steering_state=ctx.steering_state,
            nss_context=nss_context,
            slab_context=slab_context,
            resume=resume,
            continuation=continuation,
            restored_agent_state=restored_agent_state,
            user_id=ctx.user_id,
            authorized_target=authorized_target,
            run_mode=run_mode,
            fast_summary=fast_summary,
            token_soft_budget=token_soft_budget,
            mission_mode=mission_mode,
            auto_scope_expand=auto_scope_expand,
            c2_approved=c2_approved,
            containment_approved=containment_approved,
            root_privilege_approved=root_privilege_approved,
            target_auth=target_auth,
            existing_runtime=existing_runtime,
            keep_runtime=_RESIDENT_SESSIONS,
            runtime_sink=runtime_sink,
        )
        turn_completed = True
        new_runtime = runtime_sink.get("runtime")
        if (
            new_runtime is not None
            and existing_runtime is not None
            and new_runtime is not existing_runtime
        ):
            # 复用判定失败（磁盘被外部改过）：旧容器作废，避免两个容器并存
            # 各持一份专家句柄。工作区不动——新回合还在用同一份。
            try:
                await release_mission_runtime(existing_runtime)
            except Exception:  # noqa: BLE001
                logger.exception("释放被替换的常驻容器失败: %s", session_id)
        # 如果 Orchestrator 已经确定完成并取得 Flag，迟到的前端取消请求不得覆盖成功终态。
        mission_completed = bool(
            getattr(mission_state, "success", False)
            and str(getattr(getattr(mission_state, "phase", ""), "value", getattr(mission_state, "phase", "")))
            == "completed"
        )
        # AgentScope 的 reply_stream 可能吞掉 CancelledError，仅对未完成任务应用取消收敛。
        if ctx.cancel_requested and not mission_completed:
            status_val = "cancelled"
            phase = "cancelled"
            callback("mission_cancelled", message="任务已被用户取消", agent="system")
        else:
            phase = mission_state.phase.value if hasattr(mission_state.phase, 'value') else str(mission_state.phase)
            success = mission_state.success
            flag = mission_state.flag
            summary = mission_state.summary or ""
            if mission_state.success:
                status_val = "completed"
            else:
                status_val = "failed"
            # Summary 报告已由 run_mission 收尾阶段生成（含 PDF 落盘与 report_ready
            # 事件），此处仅落库并通知前端任务结束。
            # success/flag/phase 并入 payload：workbench 驱动器（workbench_nss
            # 等）从 mission_end 直接拿到成败结论，无需再 GET 会话详情兜底
            # （断流场景轮询兜底会漏判）。
            callback(
                "mission_end",
                message="任务执行已结束",
                status=status_val,
                success=success,
                flag=flag,
                phase=phase,
                agent="system",
            )
            mission_end_sent = True
        # 常驻容器：取消的回合不保留——刚被中断的 Agent/MCP 状态不可信，
        # 下次按磁盘重建更安全；completed/failed 都保留（追问可继续）。
        if status_val != "cancelled":
            resident_kept = _remember_resident(
                session_id, ctx, runtime_sink, turn_runner,
            ) is not None
        if not resident_kept:
            stale = new_runtime or (
                turn_runner.runtime if turn_runner is not None else None
            )
            if stale is not None:
                # 入表失败/取消回合：容器已无人持有，立即释放，别等泄漏。
                try:
                    await _release_session_resources(
                        session_id, ctx.user_id, stale,
                    )
                except Exception:  # noqa: BLE001
                    logger.exception("释放未入表的常驻容器失败: %s", session_id)
    except asyncio.CancelledError:
        # Summary 属于任务完成后的报告阶段。即使用户在报告生成期间触发
        # 取消，也不能覆盖已经由 Orchestrator 固化的成功终态。
        mission_completed = bool(
            mission_state is not None
            and getattr(mission_state, "success", False)
            and str(getattr(getattr(mission_state, "phase", ""), "value", getattr(mission_state, "phase", "")))
            == "completed"
        )
        if mission_completed:
            status_val = "completed"
            phase = "completed"
            summary = mission_state.summary or summary
            callback(
                "report_error",
                message="Summary Agent 在任务完成后被中断，已保留成功终态和结构化摘要",
                agent="system",
            )
        else:
            status_val = "cancelled"
            phase = "cancelled"
            callback("mission_cancelled", message="任务已被用户取消", agent="system")
    except Exception as exc:
        confirmed_success = bool(
            mission_state is not None
            and getattr(mission_state, "success", False)
            and str(getattr(getattr(mission_state, "phase", ""), "value", getattr(mission_state, "phase", "")))
            == "completed"
        )
        if confirmed_success:
            status_val = "completed"
            phase = "completed"
            success = True
            flag = getattr(mission_state, "flag", flag)
            summary = getattr(mission_state, "summary", summary) or summary
            callback(
                "report_error", message=f"任务成功后的收尾步骤异常：{exc}", agent="system",
            )
        else:
            status_val = "failed"
            phase = "failed"
            callback("error", message=f"任务异常：{exc}", agent="system")
    except BaseException as exc:  # noqa: BLE001 - 结构性兜底，见下
        # 2026-11-15 压测复盘：畸形归档曾以 SystemExit（BaseException 子类）
        # 穿透 except Exception 杀死整个 uvicorn 进程。源头已改抛 RuntimeError
        # （21317c0），此处是结构性兜底：会话任务协程内的任何 BaseException
        # （SystemExit / GeneratorExit / C 扩展异常等）都收敛为该会话 failed
        # ——写入 error 事件与会话审计后由 finally 统一落库，任务级异常
        # 永不升级为进程级死亡。唯一例外 KeyboardInterrupt：它是运维停止
        # 整个服务的信号，保持向上传递交给 uvicorn 的关闭流程。
        status_val = "failed"
        phase = "failed"
        callback(
            "error",
            message=f"任务协程异常终止 {type(exc).__name__}: {exc}",
            agent="system",
        )
        if isinstance(exc, KeyboardInterrupt):
            raise
    finally:
        # 回合未正常完成：run_mission 因 keep_runtime 跳过了释放，这里补上，
        # 否则容器/工作区无人持有。释放失败不得中断后面的落库与事件收尾。
        if not turn_completed and _RESIDENT_SESSIONS:
            try:
                await _release_session_resources(
                    session_id, ctx.user_id, runtime_sink.get("runtime"),
                )
            except BaseException:  # noqa: BLE001 - 含取消，收尾优先
                logger.exception("回合异常释放常驻资源失败: %s", session_id)
        if mission_state is None or status_val == "cancelled":
            existing = await asyncio.to_thread(session_store.get_session, session_id) or {}
            current_title = str(existing.get("title") or "安全测试任务")
            if current_title == str(existing.get("target") or ""):
                current_title = "安全测试任务"
            prefix = f"[{session_id[:8]}]"
            if not current_title.startswith(prefix):
                current_title = f"{prefix} {current_title}"
            outcome = "任务已取消" if status_val == "cancelled" else "任务异常结束"
            callback(
                "session_title",
                title=f"{current_title} - {outcome}",
                agent="system",
            )
        # 异常或取消时也固化尚未收到 end 的工具参数，避免历史缺失。
        for tool_call_id, tool in tuple(ctx.tool_buffers.items()):
            callback(
                "tool_call_end",
                agent=tool.get("agent", ""),
                tool_call_id=tool_call_id,
                tool_name=tool.get("tool_name", ""),
            )
        if not mission_end_sent:
            # 异常/取消路径的收尾事件同样透出 success/flag/phase（与主路径
            # payload 契约一致，见上方 mission_end 注释）。
            callback(
                "mission_end",
                message="任务已结束",
                status=status_val,
                success=success,
                flag=flag,
                phase=phase,
            )
        await _flush_persistence()
        terminal_fields: dict[str, Any] = {
            "status": status_val,
            "phase": phase,
            "success": success,
            "flag": flag,
            "summary": summary,
        }
        stored_approval = await asyncio.to_thread(session_store.get_session, session_id) or {}
        if any(stored_approval.get(key) for key in ("pending_approval", "pending_scope_approval", "pending_exploitation_approval")):
            terminal_fields.update(
                pending_approval=None,
                pending_scope_approval=None,
                pending_exploitation_approval=None,
            )
            if stored_approval.get("approval_status") == "pending":
                terminal_fields.update(
                    approval_status="cancelled",
                    approval_decision="任务结束前审批未完成",
                    approval_resolved_at=datetime.now().astimezone().isoformat(),
                )
            if stored_approval.get("scope_approval_status") == "pending":
                terminal_fields.update(
                    scope_approval_status="cancelled",
                    scope_approval_decision="任务结束前审批未完成",
                    scope_approval_resolved_at=datetime.now().astimezone().isoformat(),
                )
        await ps.submit([
            session_update_operation(session_id, **terminal_fields),
        ], wait=True)
        # 常驻容器仍活着：投影改 idle（任务没有在跑，但会话是热的）。
        # 必须在上面的终态写入之后覆盖，且走绕过终结性守卫的专用函数。
        if resident_kept:
            try:
                await asyncio.to_thread(
                    session_store.mark_session_idle, session_id,
                )
            except Exception:  # noqa: BLE001 - 投影失败不影响收尾
                logger.exception("会话 idle 投影失败: %s", session_id)
        # 保存到长期记忆
        try:
            await asyncio.to_thread(
                _save_long_term_memory,
                session_id, target, goal, phase, success, flag, summary,
            )
        except Exception:
            pass
        # 跨任务资产索引（快速模式与 CLI→API 的补口；标准模式已在收尾时索引）
        try:
            await asyncio.to_thread(_index_mission_assets, session_id)
        except Exception:  # noqa: BLE001
            pass
        # 终态会话保留轻量上下文：SSE 订阅心跳与终态后追问（QA）共用。
        # Agent/进程/工作区对象已在上方全部回收，ctx 只承载事件订阅。
        _active_sessions.pop(session_id, None)
        ctx.task = None
        ctx.agent_tasks.clear()
        ctx.pending_approval_request = None
        ctx.approval_decision_submitted = False
        while len(_terminal_contexts) >= _TERMINAL_CTX_LIMIT:
            _terminal_contexts.pop(next(iter(_terminal_contexts)), None)
        _terminal_contexts[session_id] = ctx


@asynccontextmanager
async def _app_lifespan(_: FastAPI):
    global _workspace_janitor_task
    await ps.start_persistence()
    try:
        repaired = await ps.reconcile_mission_states(_sessions_dir)
    except Exception:
        await ps.stop_persistence()
        raise
    if repaired:
        logger.info("启动时已从 Mission JSON 校正 %d 条会话索引", repaired)
    # 进程刚起来，任何 active 都不可能真在跑（_active_sessions 为空）——把上一
    # 次运行留下的孤儿收敛为 interrupted。phase 与 checkpoint 不动，恢复入口
    # 照常可用；不收敛的话仪表板的"进行中"会永远虚高。
    try:
        orphans = await asyncio.to_thread(
            retention.reconcile_orphan_sessions,
            running_session_ids=set(_active_sessions),
        )
    except Exception:
        logger.exception("孤儿会话收敛失败（不阻断启动）")
    else:
        if orphans.get("interrupted"):
            logger.info(
                "启动时已把 %d 个无人认领的 active 会话标为 interrupted（可 resume）",
                orphans["interrupted"],
            )
    _workspace_janitor_task = asyncio.create_task(
        _workspace_janitor_loop(), name="lingshu-workspace-janitor",
    )
    # 跨任务资产索引回填：后台线程扫 mission JSON，未变化的会话按 mtime 跳过；
    # 索引是增强能力，失败只记日志，不阻断启动。
    try:
        runtime_cfg = RuntimeConfig.from_env()
        if getattr(runtime_cfg, "cross_mission_index", True):
            from core.asset_index import start_backfill_thread

            start_backfill_thread()
    except Exception:  # noqa: BLE001
        logger.exception("跨任务资产索引回填启动失败（不阻断启动）")
    antsword = get_antsword_service()
    try:
        try:
            await antsword.start()
        except Exception as exc:  # AntSword 故障不应阻止 WebUI 和其他 Agent 启动
            antsword.last_error = str(exc)
            logger.exception("AntSword MCP 自动启动失败")

        async with agentscope_lifespan():
            rag = get_rag_service(_PROJECT_ROOT)
            # 知识库是可选子系统；嵌入端点或 Milvus Lite 不可用时不能阻塞
            # FastAPI 的 startup。后台初始化完成后，/api/knowledge/status
            # 会反映 available/error，检索接口在 ready 前安全返回不可用状态。
            rag_start_task = asyncio.create_task(
                rag.start(), name="lingshu-rag-startup",
            )
            def _log_rag_startup(task: asyncio.Task) -> None:
                if task.cancelled():
                    return
                error = task.exception()
                if error is not None:
                    logger.error(
                        "知识库后台初始化异常: %s", error,
                        exc_info=(type(error), error, error.__traceback__),
                    )

            rag_start_task.add_done_callback(_log_rag_startup)
            try:
                yield
            finally:
                active_tasks = [
                    ctx.task for ctx in _active_sessions.values()
                    if ctx.task is not None and not ctx.task.done()
                ]
                for task in active_tasks:
                    task.cancel()
                if active_tasks:
                    await asyncio.gather(*active_tasks, return_exceptions=True)
                _active_sessions.clear()
                if _workspace_janitor_task is not None:
                    _workspace_janitor_task.cancel()
                    with suppress(asyncio.CancelledError):
                        await _workspace_janitor_task
                    _workspace_janitor_task = None
                await get_workspace_service().close_all()
                if not rag_start_task.done():
                    rag_start_task.cancel()
                    with suppress(asyncio.CancelledError):
                        await rag_start_task
                for task in tuple(_background_tasks):
                    task.cancel()
                if _background_tasks:
                    await asyncio.gather(*tuple(_background_tasks), return_exceptions=True)
                await rag.close()
                await ps.stop_persistence()
    finally:
        if _workspace_janitor_task is not None:
            _workspace_janitor_task.cancel()
            with suppress(asyncio.CancelledError):
                await _workspace_janitor_task
            _workspace_janitor_task = None
        # 常驻容器：退出前关闭 Attack/Reserve 的 MCP 会话；工作区由
        # close_all 统一关闭。clear() 保证条目不会在关闭后仍被复用。
        for entry in _resident.clear():
            try:
                await release_mission_runtime(entry.runner.runtime)
            except Exception:  # noqa: BLE001 - 退出路径尽力而为
                logger.exception("退出时释放常驻容器失败: %s", entry.session_id)
        await get_workspace_service().close_all()
        await ps.stop_persistence()
        await antsword.stop()


app = FastAPI(
    title="灵枢 Lingshu — Web 控制台",
    description="多智能体授权安全测试系统前端 API",
    version=get_version(),
    lifespan=_app_lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/integrations/antsword/status")
async def antsword_status(current_user: dict = Depends(get_current_user)):
    """返回 API 托管的 AntSword MCP 进程与端口状态。"""
    del current_user
    return await get_antsword_service().status()


def _mcp_command_path(config_env: str, names: tuple[str, ...]) -> str | None:
    """解析 MCP 启动器，但仅供健康检查使用，绝不向前端返回绝对路径。"""
    configured = os.getenv(config_env, "").strip()
    if configured:
        candidate = Path(configured).expanduser()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate.resolve())
        resolved = shutil.which(configured)
        if resolved:
            return resolved
        return None
    for name in names:
        resolved = shutil.which(name)
        if resolved:
            return resolved
        candidate = Path.home() / ".local" / "bin" / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate.resolve())
    return None


def _mcp_preflight_status() -> list[dict[str, Any]]:
    """返回 stdio MCP 的无副作用预检结果。

    不在状态页启动 IDA/GDB 子进程，避免一次查看面板就创建数据库或调试会话；
    真正的 MCP 握手仍在对应专家被调度时完成并由会话事件记录错误。
    """
    ida_command = _mcp_command_path("LINGSHU_IDALIB_MCP_COMMAND", ("idalib-mcp",))
    ida_dir_value = os.getenv("LINGSHU_IDA_DIR", os.getenv("IDADIR", "")).strip()
    ida_dir = Path(ida_dir_value).expanduser() if ida_dir_value else None
    if ida_dir is None:
        for name in ("idat", "idat64", "ida"):
            discovered = shutil.which(name)
            if discovered:
                ida_dir = Path(discovered).resolve().parent
                break
    ida_binary_ready = bool(
        ida_dir and any((ida_dir / name).is_file() for name in ("idat", "idat64", "ida"))
    )
    ida_errors = []
    if not ida_command:
        ida_errors.append("未找到 idalib-mcp；请设置 LINGSHU_IDALIB_MCP_COMMAND 或加入 PATH")
    if not ida_binary_ready:
        ida_errors.append("未找到有效 IDA 目录；请设置 LINGSHU_IDA_DIR")

    gdb_command = _mcp_command_path("LINGSHU_GDB_MCP_COMMAND", ("gdb-multi-mcp",))
    uvx_command = _mcp_command_path("LINGSHU_UVX_COMMAND", ("uvx",))
    gdb_binary = shutil.which("gdb")
    gdb_errors = []
    if not gdb_binary:
        gdb_errors.append("未找到 gdb 可执行文件")
    if not gdb_command and not uvx_command:
        gdb_errors.append("未找到 gdb-multi-mcp 或 uvx")
    gdb_fallback = bool(
        (gdb_command and Path(gdb_command).name.lower().startswith("uvx"))
        or (not gdb_command and uvx_command)
    )

    return [
        {
            "id": "ida-lib-mcp",
            "category": "mcp",
            "kind": "mcp_stdio",
            "status": "available" if not ida_errors else "missing",
            "command": "stdio · idalib-mcp",
            "roles": ["reserve"],
            "risk": "local_analysis",
            "approval_required": False,
            "description": "IDA Lib MCP：为 Reserve 提供只读反编译、反汇编和 IDB 会话能力。",
            "usage_hint": "调度 Reserve 时再建立 stdio MCP 连接。",
            "alternatives": ["objdump", "readelf", "rabin2", "radare2"],
            "version": "启动前检查通过" if not ida_errors else "",
            "error": "；".join(ida_errors),
        },
        {
            "id": "gdb-multi-mcp",
            "category": "mcp",
            "kind": "mcp_stdio",
            "status": "missing" if gdb_errors else "degraded" if gdb_fallback else "available",
            "command": "stdio · gdb-multi-mcp" if gdb_command else "stdio · uvx gdb-multi-mcp",
            "roles": ["reserve"],
            "risk": "local_analysis",
            "approval_required": False,
            "description": "GDB Multi MCP：为 Reserve 提供本地二进制和核心转储调试能力。",
            "usage_hint": "优先使用已安装的 gdb-multi-mcp；uvx 仅作为离线缓存回退。",
            "alternatives": ["ida-lib-mcp", "objdump", "readelf"],
            "version": "启动前检查通过" if not gdb_errors and not gdb_fallback else "uvx 离线回退",
            "error": "；".join(
                [*gdb_errors, *( ["未发现已安装的 gdb-multi-mcp；运行时依赖 uvx 本地缓存"] if gdb_fallback else [])],
            ),
        },
    ]


async def _mcp_health_snapshot() -> list[dict[str, Any]]:
    """合并 stdio 预检与 AntSword HTTP MCP 的实时就绪状态。"""
    items = await asyncio.to_thread(_mcp_preflight_status)
    antsword = await get_antsword_service().status()
    ready = bool(antsword.get("ready"))
    last_error = str(antsword.get("last_error") or "")
    items.append({
        "id": "antsword-mcp",
        "category": "mcp",
        "kind": "mcp_http",
        "status": "available" if ready else "degraded",
        "command": "HTTP/SSE · AntSword MCP",
        "roles": ["attack"],
        "risk": "exploitation",
        "approval_required": True,
        "description": "API 托管的 AntSword MCP；仅在发现 WebShell 证据后由 Attack 按需连接。",
        "usage_hint": "服务未就绪时检查 AntSword 启动器、DISPLAY/Xvfb 和 WorkDir/antsword-mcp.log。",
        "alternatives": [],
        "version": "服务已就绪" if ready else "服务未就绪",
        "error": last_error or ("端口服务未监听" if not ready else ""),
    })
    return items


@app.get("/api/tooling/catalog")
async def tooling_catalog(
    refresh: bool = False,
    current_user: dict = Depends(get_current_user),
):
    """返回登录用户可查看的完整工具健康状态，不暴露宿主机绝对路径。"""
    del current_user
    items = await asyncio.to_thread(
        get_tool_catalog().snapshot, refresh=refresh, include_version=True,
    )
    items.extend(await _mcp_health_snapshot())
    python_environment = await asyncio.to_thread(python_environment_snapshot)
    counts: dict[str, int] = {}
    for item in items:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    return {
        "tools": [
            {
                key: item[key]
                for key in (
                    "id", "category", "kind", "status", "command", "roles",
                    "risk", "approval_required", "description", "usage_hint", "alternatives",
                    "version", "error",
                )
            }
            for item in items
        ],
        "counts": counts,
        "environment": {"python": python_environment},
    }

# ── JWT 认证中间件 ──
_AUTH_SKIP_PATHS = (
    "/",
    "/index.html",
    "/session_state.js",
    "/api_client.js",
    "/agent_transport.js",
    "/iconpark-icons.js",
    "/assets",
    "/logo2.png",
    "/logored.png",
    "/docs",
    "/openapi.json",
    "/redoc",
    "/favicon.ico",
    "/auth/login",
    "/auth/register",
    "/api/version",
    "/superadmin",
    "/settings",
)


class JWTAuthMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        path = request.url.path.rstrip("/") or "/"
        if any(path == p or path.startswith(p + "/") for p in _AUTH_SKIP_PATHS):
            return await call_next(request)

        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return Response(
                status_code=401,
                content=json.dumps({"detail": "需要 Bearer Token 认证"}),
                media_type="application/json",
            )
        token = auth[7:]
        try:
            payload = decode_access_token(token)
        except HTTPException:
            return Response(
                status_code=401,
                content=json.dumps({"detail": "无效的认证令牌"}),
                media_type="application/json",
            )

        # 预加载用户对象，避免路由层 get_current_user 重复查询 DB
        try:
            user = await asyncio.to_thread(get_user_by_username, payload["username"])
        except Exception:
            user = None

        if not user:
            return Response(
                status_code=401,
                content=json.dumps({"detail": "用户不存在"}),
                media_type="application/json",
            )

        if int(payload.get("auth_epoch", -1)) != int(user.get("auth_epoch", 0)):
            return Response(
                status_code=401,
                content=json.dumps({"detail": "登录状态已失效，请重新登录"}),
                media_type="application/json",
            )

        # 存储完整的用户对象，供 get_current_user 直接使用
        request.state.current_user = {
            "id": user["id"],
            "username": user["username"],
            "email": user.get("email", ""),
            "role": user["role"],
            "onboarded": bool(user.get("onboarded")),
        }
        return await call_next(request)


class UploadBodyLimitMiddleware(BaseHTTPMiddleware):
    """在 multipart 解析前按 Content-Length 拒绝明显超限的上传。"""

    async def dispatch(self, request: Request, call_next):
        if request.url.path.rstrip("/") == "/api/mission/upload":
            max_total = max(
                1,
                int(os.getenv("LINGSHU_UPLOAD_MAX_BATCH_BYTES", str(300 * 1024 * 1024))),
            )
            content_length = request.headers.get("content-length")
            if content_length:
                try:
                    too_large = int(content_length) > max_total + 2 * 1024 * 1024
                except ValueError:
                    return Response(
                        status_code=400,
                        content=json.dumps({"detail": "Content-Length 无效"}),
                        media_type="application/json",
                    )
                if too_large:
                    return Response(
                        status_code=413,
                        content=json.dumps({"detail": "上传请求体超过配置上限"}),
                        media_type="application/json",
                    )
        return await call_next(request)


app.add_middleware(JWTAuthMiddleware)
app.add_middleware(UploadBodyLimitMiddleware)
app.include_router(agentscope_control_router)
app.mount("/agentscope", agentscope_app)

# ── 初始化会话数据库 ──
session_store.init_sessions_db()

# ── 请求模型 ──
class MissionStartRequest(BaseModel):
    target: str = Field(..., description="授权目标 IP / IP:端口 / 主机名 / 文件路径")
    attachment_target: str | None = Field(
        default=None,
        description="已上传附件的服务器路径；与 target 同时提供时，target 作为网络授权目标",
    )
    goal: str = Field(default="", description="任务目标描述；为空时按任务模式自动推导（standard 渗透=评估目标，ctf/fast=获取 Flag）")
    provider: str = Field(default="deepseek", pattern="^[a-z][a-z0-9_-]{1,31}(::[0-9]+)?$", description="运行时 key：provider 或 provider::配置ID（同一供应商多条启用）")
    model: str = Field(default="", max_length=300, description="具体模型名；为空时使用该配置的默认模型")
    thinking_intensity: str = Field(default="medium", pattern="^(off|low|medium|high)$", description="思考强度: off | low | medium | high")
    qwen_tool_call_mode: str | None = Field(
        default=None, pattern="^(simple|standard)$",
        description="Qwen 工具调用难度: simple（扁平兼容）| standard（批量嵌套）",
    )
    source_session_id: str | None = Field(default=None, description="重跑来源会话ID，用于注入前次任务上下文")
    mode: str | None = Field(
        default=None, pattern="^(standard|fast)$",
        description="运行模式：standard=完整渗透工作流（默认）| fast=快速模式（单指挥官调度，主打夺旗速度）",
    )
    auto_scope_expand: bool = Field(
        default=False,
        description="测绘发现的私网新主机自动加入授权范围（仅 mlps/渗透系模式生效；公网地址永不自动）",
    )
    c2_approved: bool = Field(
        default=False,
        description="创建任务时授权 C2 持久控制（标准与快速模式均生效；创建后不可在作战台补授权，需 msfrpcd 已配置）",
    )
    containment_approved: bool | None = Field(
        default=None,
        description="创建任务时授权处置（应急响应默认开启）：允许 Agent 在封闭动作目录内"
                    "执行清除/加固/封禁等动作。未显式传值时按任务模式推断"
                    "（incident_response=true，其余=false）。",
    )
    root_privilege_approved: bool = Field(
        default=False,
        description="创建任务时授权 root 提权（应急响应）：允许处置通道在目标主机上"
                    "用 sudo 执行。非 root 登录账号（如 togje）处置 www-data 属主的"
                    "webshell 时必需——否则 mkdir/chmod/mv 全部 EACCES。"
                    "与 containment_approved 分开：后者是「允许动手」，本项是"
                    "「允许以 root 动手」。默认关闭，需操作员显式勾选。",
    )
    mission_mode: str | None = Field(
        default=None,
        pattern="^(ctf|incident_response|authorized_pentest|hybrid_taskbook|mlps)$",
        description="任务模式（可选）：显式指定后跳过 goal 文本推断。incident_response=应急响应（本地取证/日志/镜像分析）",
    )
    target_auth: dict | None = Field(
        default=None,
        description="远程处置凭据（应急响应可选）：{host,user,password,port,key_path}；"
                    "host 必须等于任务目标，仅用于 contain_apply 的 SSH 执行",
    )
    fast_summary: bool = Field(
        default=True,
        description="fast 模式收尾是否生成 Summary 报告（关=省一次总结 LLM 调用与 PDF 渲染，挂机批跑推荐关闭）",
    )
    token_soft_budget: int = Field(
        default=0, ge=0,
        description="Token 软预算：会话累计超过即自动降思考档继续执行（0=不限，默认读平台配置）",
    )
    nss_context: dict | None = Field(default=None, description="NSSCTF Arena 上下文（attempt_id/token/api_base），供在线提交 Flag")
    slab_context: dict | None = Field(default=None, description="slab-match 平台上下文（exercise_id/access_key/api_base），供在线提交 Flag")


def _normalize_user_authorized_target(value: str) -> str:
    """规范化用户输入，并将其作为本次任务的初始授权目标。

    ``run_mission`` 会据此把网络目标（及域名解析出的 IP）登记到
    ``ScopeRegistry``。在 API 入口先做一次相同的规范化，保证会话记录、
    SSE 启动事件和实际执行目标使用同一字符串。
    """
    try:
        spec = normalize_target(value)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"目标地址无效：{exc}") from exc

    if spec.kind == "network":
        if not spec.host:
            raise HTTPException(status_code=422, detail="网络目标缺少主机名或 IP 地址")
        return f"{spec.host}:{spec.port}" if spec.port is not None else spec.host
    return spec.original_input


def _normalize_uploaded_target(value: str) -> str:
    """校验前端提交的附件路径只能指向本服务的上传目录。"""
    candidate = Path(value).expanduser().resolve()
    upload_root = _upload_dir.resolve()
    if candidate == upload_root or upload_root not in candidate.parents:
        raise HTTPException(status_code=422, detail="附件路径不在受管理的上传目录内")
    if not candidate.exists():
        raise HTTPException(status_code=422, detail="上传附件已不存在，请重新上传")
    return str(candidate)


class ChatMessage(BaseModel):
    content: str
    approval_selection: dict[str, Any] | None = None


class ModelRuntimeSettingsPayload(BaseModel):
    temperature: float = Field(default=0.7, ge=0, le=2)
    top_p: float = Field(default=0.95, gt=0, le=1)
    max_tokens: int = Field(default=0, ge=0, le=1048576)
    max_retries: int = Field(default=3, ge=0, le=10)
    context_size: int = Field(default=128000, ge=1024, le=10485760)
    timeout_seconds: float = Field(default=600, ge=1, le=3600)
    thinking_enabled: bool = True


class EmbeddingConfigPayload(BaseModel):
    """超级管理员维护的嵌入模型端点；api_key 为空时编辑操作保留原密钥。"""

    name: str = Field(min_length=2, max_length=80)
    category: str = Field(pattern="^embedding$")
    provider: str = Field(default="openai-compatible", max_length=32)
    api_style: str = Field(default="embeddings", pattern="^embeddings$")
    base_url: str = Field(min_length=8, max_length=500)
    api_key: str | None = Field(default=None, max_length=4096)
    clear_api_key: bool = False
    model_name: str = Field(default="", max_length=300)
    dimensions: int = Field(default=0, ge=0, le=65536)
    pass_dimensions: bool = True
    enabled: bool = False
    settings: ModelRuntimeSettingsPayload = Field(default_factory=ModelRuntimeSettingsPayload)


class ProviderModelSettingsPayload(BaseModel):
    """单个模型的超参数（温度 / top_p / top_k / 思考 / 上下文等）。"""

    temperature: float = Field(default=0.7, ge=0, le=2)
    top_p: float = Field(default=0.95, gt=0, le=1)
    top_k: int | None = Field(default=None, ge=1, le=128)
    max_tokens: int = Field(default=0, ge=0, le=1048576)
    max_retries: int = Field(default=3, ge=0, le=10)
    context_size: int = Field(default=128000, ge=1024, le=10485760)
    timeout_seconds: float = Field(default=600, ge=1, le=3600)
    thinking_enabled: bool = True
    thinking_budget: int = Field(default=0, ge=0, le=1048576)


class ProviderModelPayload(BaseModel):
    name: str = Field(min_length=1, max_length=300)
    enabled: bool = True
    vision: bool = False
    settings: ProviderModelSettingsPayload = Field(
        default_factory=ProviderModelSettingsPayload,
    )


class ProviderModelUpdatePayload(BaseModel):
    """更新单个模型；``model`` 指定目标模型名，省略字段保持不变。"""

    model: str = Field(min_length=1, max_length=300)
    name: str | None = Field(default=None, min_length=1, max_length=300)
    enabled: bool | None = None
    vision: bool | None = None
    settings: ProviderModelSettingsPayload | None = None


class LLMProviderPayload(BaseModel):
    """供应商端点（添加向导产物：凭据 + 启用工具 + 初始模型列表）。"""

    name: str = Field(min_length=2, max_length=80)
    provider: str = Field(min_length=2, max_length=32)
    api_style: str = Field(pattern="^(chat_completions|responses|anthropic|gemini)$")
    base_url: str = Field(default="", max_length=500)
    gateway_mode: str = Field(default="base_url", pattern="^(base_url|full_endpoint)$")
    enabled_tools: list[str] = Field(default_factory=list, max_length=8)
    api_key: str | None = Field(default=None, max_length=4096)
    clear_api_key: bool = False
    enabled: bool = False
    models: list[ProviderModelPayload] = Field(default_factory=list, max_length=64)


class ProbeModelsRequest(BaseModel):
    provider: str = Field(min_length=2, max_length=32)
    base_url: str = Field(default="", max_length=500)
    api_key: str = Field(default="", max_length=4096)


class AgentModelBindingInput(BaseModel):
    """单个 Agent 角色的模型绑定；thinking_intensity 为空表示跟随主模型。"""

    provider: str = Field(min_length=1, max_length=64)
    model: str = Field(min_length=1, max_length=300)
    thinking_intensity: str | None = Field(default=None, pattern="^(off|low|medium|high)$")


class AgentModelBindingsPayload(BaseModel):
    """整体保存用户级 Agent 模型分工；某角色传 null 表示清除绑定。"""

    bindings: dict[str, AgentModelBindingInput | None]


# ── 前次任务上下文构建（"再打一次"重跑用）──
_CONTEXT_MAX_TOTAL = 4000
_CONTEXT_FINDING_MAX = 500
_CONTEXT_ATTACK_MAX = 300
_CONTEXT_MAX_ITEMS = 5


def _build_initial_context(source_session_id: str, user_id: str) -> str | None:
    """从旧会话的 MissionState JSON 构建前次任务摘要上下文。

    Returns:
        摘要文本；会话不存在/无权访问/读失败时返回 None（静默降级）。
    """
    session = session_store.get_session(source_session_id)
    if not session or session.get("user_id") != user_id:
        return None
    session_file = _sessions_dir / f"{source_session_id}.json"
    if not session_file.is_file():
        return None
    try:
        data = json.loads(session_file.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None

    lines: list[str] = []
    lines.append(f"前次目标：{data.get('target', '未知')}")
    lines.append(f"前次任务目标：{data.get('goal', '未知')}")
    phase = data.get("phase", "未知")
    success = data.get("success")
    flag = data.get("flag")
    result_desc = "成功" if success else ("失败" if success is False else "未完成（中断）")
    lines.append(f"前次结果：{result_desc}（终态阶段: {phase}）")
    if flag:
        lines.append(f"前次已获取 Flag：{flag}")

    findings = data.get("findings", [])[-_CONTEXT_MAX_ITEMS:]
    if findings:
        lines.append("")
        lines.append("【前次侦察发现】")
        for f in findings:
            src = f.get("source", "?")
            report = (f.get("report") or "")[:_CONTEXT_FINDING_MAX].strip()
            if report:
                lines.append(f"- [{src}] {report}")

    attack_chain = data.get("attack_chain", [])[-_CONTEXT_MAX_ITEMS:]
    if attack_chain:
        lines.append("")
        lines.append("【前次攻击链】")
        for step in attack_chain:
            obj = (step.get("objective") or "")[:120].strip()
            report = (step.get("report") or "")[:_CONTEXT_ATTACK_MAX].strip()
            lines.append(f"- 目标: {obj}")
            if report:
                lines.append(f"  结果: {report}")

    summary = (data.get("summary") or "").strip()
    if summary:
        lines.append("")
        lines.append(f"【前次任务总结】{summary[:1000]}")

    text = "\n".join(lines)
    if len(text) > _CONTEXT_MAX_TOTAL:
        text = text[:_CONTEXT_MAX_TOTAL] + "\n... (上下文已截断)"
    return text


# ── 版本信息（登录页无需认证） ──
_runtime_version_cache: dict[str, str] | None = None


@app.get("/api/version")
async def get_runtime_version():
    global _runtime_version_cache
    if _runtime_version_cache is not None:
        return _runtime_version_cache
    branch = os.getenv("LINGSHU_GIT_BRANCH", "unknown")
    commit = os.getenv("LINGSHU_GIT_COMMIT", "unknown")
    try:
        branch_result = await asyncio.to_thread(
            subprocess.run,
            ["git", "-C", str(_PROJECT_ROOT), "branch", "--show-current"],
            capture_output=True, text=True, timeout=2, check=False,
        )
        commit_result = await asyncio.to_thread(
            subprocess.run,
            ["git", "-C", str(_PROJECT_ROOT), "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=2, check=False,
        )
        branch = branch_result.stdout.strip() or branch
        commit = commit_result.stdout.strip() or commit
    except (OSError, subprocess.SubprocessError):
        pass
    _runtime_version_cache = {
        "version": get_version(),
        "branch": branch,
        "commit": commit,
    }
    return _runtime_version_cache


# ── 认证路由 ──
@app.post("/auth/register", response_model=TokenResponse)
async def register(data: UserCreate):
    invite_code = os.getenv("LINGSHU_REGISTRATION_INVITE_CODE", "").strip()
    if not invite_code or data.invite_code.strip() != invite_code:
        raise HTTPException(status_code=403, detail="当前未开放公开注册，请使用有效邀请码")
    try:
        # bcrypt 哈希属于 CPU 密集操作，不能阻塞 FastAPI 事件循环。
        user = await asyncio.to_thread(
            create_user, data.username, data.password, data.email,
        )
        token, expires_in = create_access_token(user["id"], user["username"], user["role"], user.get("auth_epoch", 0))
        return TokenResponse(access_token=token, username=user["username"], expires_in=expires_in)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/auth/login", response_model=TokenResponse)
async def login(data: UserLogin):
    from core.auth import get_user_by_username as _get_user

    def authenticate_and_touch() -> dict | None:
        user = _get_user(data.username)
        if not user or not verify_password(data.password, user["password_hash"]):
            return None
        # 与密码校验放入同一工作线程，避免 SQLite 与 bcrypt 分别阻塞
        # 主事件循环。
        from core.auth import get_db
        from datetime import datetime, timezone
        conn = get_db()
        try:
            conn.execute(
                "UPDATE users SET last_login = ? WHERE username = ?",
                (datetime.now(timezone.utc).isoformat(), data.username),
            )
            conn.commit()
        finally:
            conn.close()
        return user

    user = await asyncio.to_thread(authenticate_and_touch)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="用户名或密码错误")
    token, expires_in = create_access_token(user["id"], user["username"], user["role"], user.get("auth_epoch", 0))
    return TokenResponse(access_token=token, username=user["username"], expires_in=expires_in)


@app.get("/auth/me")
async def get_me(current_user: dict = Depends(get_current_user)):
    return current_user


class ProfileUpdatePayload(BaseModel):
    username: str = Field(min_length=2, max_length=32)
    email: str = Field(default="", max_length=120)


class PasswordChangePayload(BaseModel):
    old_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)


@app.get("/auth/profile")
async def get_profile(current_user: dict = Depends(get_current_user)):
    """当前登录用户的资料（自助设置页展示）。"""
    profile = await asyncio.to_thread(get_user_by_id, int(current_user["id"]))
    if not profile:
        raise HTTPException(status_code=404, detail="用户不存在")
    return profile


@app.put("/auth/profile")
async def update_profile(
    data: ProfileUpdatePayload,
    current_user: dict = Depends(get_current_user),
):
    """自助修改登录名与邮箱。"""
    profile = await asyncio.to_thread(
        update_user_profile, int(current_user["id"]), data.username, data.email,
    )
    return {"profile": profile, "message": "资料已更新"}


@app.put("/auth/password")
async def change_password(
    data: PasswordChangePayload,
    current_user: dict = Depends(get_current_user),
):
    """自助修改密码：成功后所有旧登录态失效（含当前 Token），需重新登录。"""
    await asyncio.to_thread(
        change_own_password,
        int(current_user["id"]), data.old_password, data.new_password,
    )
    return {"message": "密码已修改，所有登录状态已失效，请使用新密码重新登录"}


@app.put("/auth/onboarded")
async def mark_user_onboarded(current_user: dict = Depends(get_current_user)):
    """标记当前用户已完成首次登录引导向导（幂等）。"""
    await asyncio.to_thread(mark_onboarded, int(current_user["id"]))
    return {"message": "引导已完成"}


@app.post("/auth/logout")
async def logout(current_user: dict = Depends(get_current_user)):
    return {"message": "登出成功"}


def _require_superadmin(current_user: dict) -> dict:
    """系统用户操作仅允许独立的 superadmin 角色执行。"""
    if current_user.get("role") != "superadmin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="需要超级管理员权限")
    return current_user


@app.get("/api/superadmin/users")
async def superadmin_users(current_user: dict = Depends(get_current_user)):
    _require_superadmin(current_user)
    return {"users": await asyncio.to_thread(list_users)}


@app.get("/api/superadmin/tooling/status")
async def superadmin_tooling_status(
    refresh: bool = False,
    current_user: dict = Depends(get_current_user),
):
    """返回完整工具健康状态；refresh=true 时重新探测版本与路径。"""
    _require_superadmin(current_user)
    items = await asyncio.to_thread(
        get_tool_catalog().snapshot,
        refresh=refresh,
        include_version=True,
    )
    counts: dict[str, int] = {}
    for item in items:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    return {"tools": items, "counts": counts, "manifest_schema_version": 1}


@app.get("/api/superadmin/runtime-health")
async def superadmin_runtime_health(current_user: dict = Depends(get_current_user)):
    """Expose persistence backlog, SQLite mode and workspace/disk lifecycle metrics."""
    _require_superadmin(current_user)
    workspace = get_workspace_service()
    workspace_health, sqlite_status = await asyncio.gather(
        workspace.health(
            extra_paths={"uploads": _upload_dir, "reports": _reports_dir, "task_memory": _sessions_dir},
        ),
        asyncio.to_thread(session_store.sqlite_health),
    )
    return {
        "status": "degraded" if (
            workspace_health["disk"]["waterline_reached"]
        ) else "ok",
        "persistence": {**sqlite_status, **ps.health()},
        "workspace": workspace_health,
        "realtime": {
            "active_sessions": len(_active_sessions),
            "subscribers": sum(len(ctx.subscribers) for ctx in _active_sessions.values()),
            "resyncs": sum(ctx.sse_resyncs for ctx in _active_sessions.values()),
            "buffer_chars": sum(
                len(text)
                for ctx in _active_sessions.values()
                for text in ctx.stream_buffers.values()
            ),
        },
    }


@app.put("/api/superadmin/users/{user_id}/password")
async def superadmin_reset_password(
    user_id: int,
    data: PasswordReset,
    current_user: dict = Depends(get_current_user),
):
    _require_superadmin(current_user)
    await asyncio.to_thread(reset_user_password, user_id, data.password)
    return {"message": "密码已重置；该用户的既有登录状态已失效"}


@app.delete("/api/superadmin/users/{user_id}")
async def superadmin_delete_user(user_id: int, current_user: dict = Depends(get_current_user)):
    _require_superadmin(current_user)
    if user_id == current_user["id"]:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="不能删除当前超级管理员账户")
    users = await asyncio.to_thread(list_users)
    target = next((item for item in users if item["id"] == user_id), None)
    if target and target.get("role") == "superadmin":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="不能删除超级管理员账户")
    await asyncio.to_thread(delete_user, user_id)
    return {"message": "用户已删除"}


def _provider_payload(data: LLMProviderPayload) -> dict[str, Any]:
    payload = data.model_dump() if hasattr(data, "model_dump") else data.dict()
    fields_set = getattr(data, "model_fields_set", getattr(data, "__fields_set__", set()))
    for key in ("api_key", "clear_api_key"):
        if key not in fields_set:
            payload.pop(key, None)
    return payload


def _model_entry_payload(
    data: ProviderModelPayload | ProviderModelUpdatePayload,
) -> dict[str, Any]:
    """创建用全量 dump；更新用 exclude_unset（仅提交显式修改的字段）。"""
    if isinstance(data, ProviderModelUpdatePayload):
        return data.model_dump(exclude_unset=True)
    return data.model_dump()


def _embedding_payload(data: EmbeddingConfigPayload) -> dict[str, Any]:
    payload = data.model_dump() if hasattr(data, "model_dump") else data.dict()
    fields_set = getattr(data, "model_fields_set", getattr(data, "__fields_set__", set()))
    for key in ("api_key", "clear_api_key"):
        if key not in fields_set:
            payload.pop(key, None)
    return payload


async def _reload_embedding_after_change(category: str) -> dict[str, Any] | None:
    """嵌入配置保存后热重载 RAG；失败状态随响应返回，不回滚已保存配置。"""
    if category != "embedding":
        return None
    rag = get_rag_service(_PROJECT_ROOT)
    await rag.reload_runtime()
    return rag.status()


# ══════════════════════════════════════════════════
# 大模型供应商管理（v2：供应商 → 模型列表 → 每模型超参数 → 原生工具）
# ══════════════════════════════════════════════════

@app.get("/api/superadmin/providers/catalog")
async def superadmin_provider_catalog(current_user: dict = Depends(get_current_user)):
    """内置供应商目录（添加向导第一步：选择供应商）。"""
    _require_superadmin(current_user)
    return {"providers": provider_catalog()}


@app.get("/api/superadmin/model-providers")
async def superadmin_list_llm_providers(current_user: dict = Depends(get_current_user)):
    """超管可管理的 LLM 配置：平台池 + 自己的私有配置。"""
    _require_superadmin(current_user)
    providers = await asyncio.to_thread(
        list_llm_providers,
        owner_user_id=int(current_user["id"]),
        owner_is_superadmin=True,
    )
    return {"providers": providers}


@app.post("/api/superadmin/model-providers", status_code=status.HTTP_201_CREATED)
async def superadmin_create_llm_provider(
    data: LLMProviderPayload,
    current_user: dict = Depends(get_current_user),
):
    _require_superadmin(current_user)
    try:
        provider = await asyncio.to_thread(
            create_llm_provider, _provider_payload(data), current_user["id"],
        )
        return {"provider": provider}
    except ModelRegistryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.put("/api/superadmin/model-providers/{provider_id}")
async def superadmin_update_llm_provider(
    provider_id: int,
    data: LLMProviderPayload,
    current_user: dict = Depends(get_current_user),
):
    _require_superadmin(current_user)
    try:
        provider = await asyncio.to_thread(
            update_llm_provider, provider_id, _provider_payload(data), current_user["id"],
            actor_user_id=int(current_user["id"]),
            actor_is_superadmin=True,
        )
        return {"provider": provider}
    except ModelRegistryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.delete("/api/superadmin/model-providers/{provider_id}")
async def superadmin_delete_llm_provider(
    provider_id: int,
    current_user: dict = Depends(get_current_user),
):
    _require_superadmin(current_user)
    try:
        await asyncio.to_thread(
            delete_llm_provider, provider_id, current_user["id"],
            actor_user_id=int(current_user["id"]),
            actor_is_superadmin=True,
        )
        return {"message": "模型供应商配置已删除"}
    except ModelRegistryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/superadmin/model-providers/probe-models")
async def superadmin_probe_models(
    data: ProbeModelsRequest,
    current_user: dict = Depends(get_current_user),
):
    """向导第三步：按填写的凭据访问供应商 models 端点拉取模型列表。"""
    _require_superadmin(current_user)
    try:
        result = await asyncio.to_thread(
            fetch_provider_models, data.provider, data.base_url, data.api_key,
        )
        return result
    except ModelRegistryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/superadmin/model-providers/{provider_id}/probe-models")
async def superadmin_probe_models_saved(
    provider_id: int,
    current_user: dict = Depends(get_current_user),
):
    """编辑对话框：用已保存凭据重新拉取该供应商的模型列表。"""
    _require_superadmin(current_user)
    try:
        saved = await asyncio.to_thread(
            get_llm_provider, provider_id, include_secret=True,
            actor_user_id=int(current_user["id"]),
            actor_is_superadmin=True,
        )
        if saved is None:
            raise HTTPException(status_code=404, detail="模型 API 配置不存在")
        result = await asyncio.to_thread(
            fetch_provider_models,
            saved["provider"], saved.get("base_url") or "", saved.get("api_key") or "",
        )
        return result
    except ModelRegistryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/superadmin/model-providers/{provider_id}/models", status_code=status.HTTP_201_CREATED)
async def superadmin_add_provider_model(
    provider_id: int,
    data: ProviderModelPayload,
    current_user: dict = Depends(get_current_user),
):
    """向导第三步：手动添加模型（或把拉取结果加入供应商）。"""
    _require_superadmin(current_user)
    try:
        model = await asyncio.to_thread(
            add_provider_model, provider_id, _model_entry_payload(data), current_user["id"],
            actor_user_id=int(current_user["id"]),
            actor_is_superadmin=True,
        )
        return {"model": model}
    except ModelRegistryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.put("/api/superadmin/model-providers/{provider_id}/models")
async def superadmin_update_provider_model(
    provider_id: int,
    data: ProviderModelUpdatePayload,
    current_user: dict = Depends(get_current_user),
):
    """更新单个模型的超参数 / 多模态标记 / 启停（body.model 指定目标）。"""
    _require_superadmin(current_user)
    payload = _model_entry_payload(data)
    model_name = str(payload.pop("model", "") or "").strip()
    if not model_name:
        raise HTTPException(status_code=422, detail="缺少目标模型名称 model")
    try:
        model = await asyncio.to_thread(
            update_provider_model, provider_id, model_name, payload, current_user["id"],
            actor_user_id=int(current_user["id"]),
            actor_is_superadmin=True,
        )
        return {"model": model}
    except ModelRegistryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.delete("/api/superadmin/model-providers/{provider_id}/models")
async def superadmin_delete_provider_model(
    provider_id: int,
    model: str,
    current_user: dict = Depends(get_current_user),
):
    _require_superadmin(current_user)
    try:
        await asyncio.to_thread(
            delete_provider_model, provider_id, model, current_user["id"],
            actor_user_id=int(current_user["id"]),
            actor_is_superadmin=True,
        )
        return {"message": f"模型 {model} 已删除"}
    except ModelRegistryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _owner_scope(current_user: dict) -> dict[str, Any]:
    """注册表作用域参数：普通用户=自己的私有池；超级管理员=平台池+自己的。"""
    return {
        "owner_user_id": int(current_user["id"]),
        "owner_is_superadmin": current_user.get("role") == "superadmin",
    }


@app.get("/api/model-providers")
async def model_providers(current_user: dict = Depends(get_current_user)):
    """返回当前用户可用的已启用 LLM 供应商（含模型列表），供任务创建页选择。

    ``id`` 为运行时标识：provider 唯一时即 provider 名；同一 provider
    存在多条启用配置时为 ``provider::配置ID``。``models`` 为模型名列表
    （向后兼容字符串数组），``models_detail`` 额外携带 vision 标记。
    作用域：普通用户仅自己添加的私有配置；超级管理员为平台池+自己的。
    """
    scope = _owner_scope(current_user)
    providers: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in await asyncio.to_thread(
        active_llm_providers, usable_only=True, **scope,
    ):
        runtime_key = str(item.get("runtime_key") or item["provider"])
        if runtime_key in seen:
            continue
        seen.add(runtime_key)
        detail = [
            {"name": m.get("name"), "vision": bool(m.get("vision"))}
            for m in (item.get("models_detail") or [])
        ]
        providers.append({
            "id": runtime_key,
            "label": item["name"],
            "provider": item["provider"],
            "api_style": item["api_style"],
            "builtin": item["provider"] in {"deepseek", "qwen", "zhipu"},
            "models": item.get("models") or [],
            "models_detail": detail,
            "vision_model": item.get("vision_model") or "",
            "owner": "platform" if item.get("owner_id") is None else "mine",
        })
    return {"providers": providers}


# ══════════════════════════════════════════════════
# 用户级模型管理（每用户私有供应商池 + Agent 模型分工）
# 超管页面继续走 /api/superadmin/*（平台池）；本组端点对任意登录用户开放。
# ══════════════════════════════════════════════════


def _registry_http_error(exc: ModelRegistryError) -> HTTPException:
    """归属校验失败按 404 返回（不向其他用户泄露配置存在性）。"""
    if "无权访问" in str(exc):
        return HTTPException(status_code=404, detail="模型 API 配置不存在")
    return HTTPException(status_code=400, detail=str(exc))


@app.get("/api/providers/catalog")
async def user_provider_catalog(current_user: dict = Depends(get_current_user)):
    """内置供应商目录（添加向导第一步；对全部登录用户开放）。"""
    del current_user
    return {"providers": provider_catalog()}


# ── 资产测绘引擎 Key 管理（FOFA/Hunter/Shodan/ZoomEye）──

@app.get("/api/my/intel-keys")
async def my_intel_keys(current_user: dict = Depends(get_current_user)):
    """当前用户可见的测绘引擎配置（脱敏 hint，不回明文）。"""
    scope = _owner_scope(current_user)
    owner_id = None if scope.get("owner_is_superadmin") else scope["owner_user_id"]
    return {"keys": intel_keys_brief_for(owner_id)}


class IntelKeyIn(BaseModel):
    platform: str
    key: str
    email: str = ""


@app.put("/api/my/intel-keys")
async def my_set_intel_key(data: IntelKeyIn, current_user: dict = Depends(get_current_user)):
    scope = _owner_scope(current_user)
    owner_id = None if scope.get("owner_is_superadmin") else scope["owner_user_id"]
    try:
        brief = await asyncio.to_thread(
            set_intel_key, owner_id, data.platform, key=data.key, email=data.email)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return {"ok": True, "keys": brief}


@app.delete("/api/my/intel-keys/{platform}")
async def my_delete_intel_key(platform: str, current_user: dict = Depends(get_current_user)):
    scope = _owner_scope(current_user)
    owner_id = None if scope.get("owner_is_superadmin") else scope["owner_user_id"]
    brief = await asyncio.to_thread(delete_intel_key, owner_id, platform)
    return {"ok": True, "keys": brief}


@app.post("/api/my/intel-keys/{platform}/test")
async def my_test_intel_key(platform: str, current_user: dict = Depends(get_current_user)):
    """测试连接：真实查询 size=1，只回可用性不回结果。"""
    scope = _owner_scope(current_user)
    owner_id = None if scope.get("owner_is_superadmin") else scope["owner_user_id"]
    if not get_intel_keys(owner_id, platform):
        raise HTTPException(status_code=400, detail=f"{platform} 未配置 API Key")
    probe = {"fofa": 'title="test"', "hunter": 'web.title="test"',
             "shodan": "http", "zoomeye": "apache"}.get(platform, "http")
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(45, connect=15),
            headers={"User-Agent": user_agent()},
        ) as client:
            _, rows, _ = await intel_search(client, owner_id, platform, probe, size=1)
    except IntelError as exc:
        return {"ok": False, "error": str(exc)[:200]}
    return {"ok": True, "sample_count": len(rows)}


@app.get("/api/superadmin/intel-keys")
async def superadmin_intel_keys(current_user: dict = Depends(get_current_user)):
    if current_user.get("role") != "superadmin":
        raise HTTPException(status_code=403, detail="仅超级管理员")
    return {"keys": intel_keys_brief_for(None)}


@app.put("/api/superadmin/intel-keys")
async def superadmin_set_intel_key(
    data: IntelKeyIn, current_user: dict = Depends(get_current_user),
):
    if current_user.get("role") != "superadmin":
        raise HTTPException(status_code=403, detail="仅超级管理员")
    try:
        brief = await asyncio.to_thread(
            set_intel_key, None, data.platform, key=data.key, email=data.email)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"ok": True, "keys": brief}


@app.get("/api/my/model-providers")
async def my_list_llm_providers(current_user: dict = Depends(get_current_user)):
    """当前用户可管理的 LLM 供应商配置（掩码视图，管理表格用）。"""
    scope = _owner_scope(current_user)
    providers = await asyncio.to_thread(list_llm_providers, **scope)
    for item in providers:
        item["owner"] = "platform" if item.get("owner_id") is None else "mine"
    return {"providers": providers}


@app.post("/api/my/model-providers", status_code=status.HTTP_201_CREATED)
async def my_create_llm_provider(
    data: LLMProviderPayload,
    current_user: dict = Depends(get_current_user),
):
    """用户添加自己的供应商配置（owner=当前用户，私有池）。"""
    try:
        provider = await asyncio.to_thread(
            create_llm_provider,
            _provider_payload(data), current_user["id"], int(current_user["id"]),
        )
        return {"provider": provider}
    except ModelRegistryError as exc:
        raise _registry_http_error(exc) from exc


@app.put("/api/my/model-providers/{provider_id}")
async def my_update_llm_provider(
    provider_id: int,
    data: LLMProviderPayload,
    current_user: dict = Depends(get_current_user),
):
    try:
        provider = await asyncio.to_thread(
            update_llm_provider,
            provider_id, _provider_payload(data), current_user["id"],
            actor_user_id=int(current_user["id"]),
            actor_is_superadmin=current_user.get("role") == "superadmin",
        )
        return {"provider": provider}
    except ModelRegistryError as exc:
        raise _registry_http_error(exc) from exc


@app.delete("/api/my/model-providers/{provider_id}")
async def my_delete_llm_provider(
    provider_id: int,
    current_user: dict = Depends(get_current_user),
):
    try:
        await asyncio.to_thread(
            delete_llm_provider,
            provider_id, current_user["id"],
            actor_user_id=int(current_user["id"]),
            actor_is_superadmin=current_user.get("role") == "superadmin",
        )
        return {"message": "模型供应商配置已删除"}
    except ModelRegistryError as exc:
        raise _registry_http_error(exc) from exc


@app.post("/api/my/model-providers/probe-models")
async def my_probe_models(
    data: ProbeModelsRequest,
    current_user: dict = Depends(get_current_user),
):
    """向导第三步：按填写的凭据访问供应商 models 端点拉取模型列表。"""
    del current_user
    try:
        result = await asyncio.to_thread(
            fetch_provider_models, data.provider, data.base_url, data.api_key,
        )
        return result
    except ModelRegistryError as exc:
        raise _registry_http_error(exc) from exc


@app.post("/api/my/model-providers/{provider_id}/probe-models")
async def my_probe_models_saved(
    provider_id: int,
    current_user: dict = Depends(get_current_user),
):
    """编辑对话框：用已保存凭据重新拉取该供应商的模型列表（限自己的配置）。"""
    try:
        saved = await asyncio.to_thread(
            get_llm_provider, provider_id, include_secret=True,
            actor_user_id=int(current_user["id"]),
            actor_is_superadmin=current_user.get("role") == "superadmin",
        )
        if saved is None:
            raise HTTPException(status_code=404, detail="模型 API 配置不存在")
        result = await asyncio.to_thread(
            fetch_provider_models,
            saved["provider"], saved.get("base_url") or "", saved.get("api_key") or "",
        )
        return result
    except ModelRegistryError as exc:
        raise _registry_http_error(exc) from exc


@app.post("/api/my/model-providers/{provider_id}/models", status_code=status.HTTP_201_CREATED)
async def my_add_provider_model(
    provider_id: int,
    data: ProviderModelPayload,
    current_user: dict = Depends(get_current_user),
):
    try:
        model = await asyncio.to_thread(
            add_provider_model, provider_id, _model_entry_payload(data), current_user["id"],
            actor_user_id=int(current_user["id"]),
            actor_is_superadmin=current_user.get("role") == "superadmin",
        )
        return {"model": model}
    except ModelRegistryError as exc:
        raise _registry_http_error(exc) from exc


@app.put("/api/my/model-providers/{provider_id}/models")
async def my_update_provider_model(
    provider_id: int,
    data: ProviderModelUpdatePayload,
    current_user: dict = Depends(get_current_user),
):
    payload = _model_entry_payload(data)
    model_name = str(payload.pop("model", "") or "").strip()
    if not model_name:
        raise HTTPException(status_code=422, detail="缺少目标模型名称 model")
    try:
        model = await asyncio.to_thread(
            update_provider_model, provider_id, model_name, payload, current_user["id"],
            actor_user_id=int(current_user["id"]),
            actor_is_superadmin=current_user.get("role") == "superadmin",
        )
        return {"model": model}
    except ModelRegistryError as exc:
        raise _registry_http_error(exc) from exc


@app.delete("/api/my/model-providers/{provider_id}/models")
async def my_delete_provider_model(
    provider_id: int,
    model: str,
    current_user: dict = Depends(get_current_user),
):
    try:
        await asyncio.to_thread(
            delete_provider_model, provider_id, model, current_user["id"],
            actor_user_id=int(current_user["id"]),
            actor_is_superadmin=current_user.get("role") == "superadmin",
        )
        return {"message": f"模型 {model} 已删除"}
    except ModelRegistryError as exc:
        raise _registry_http_error(exc) from exc


@app.get("/api/agent-model-bindings")
async def get_my_agent_model_bindings(current_user: dict = Depends(get_current_user)):
    """当前用户的 Agent 模型分工（全部角色，未绑定为空）。"""
    bindings = await asyncio.to_thread(get_agent_model_bindings, int(current_user["id"]))
    return {
        "roles": [
            {
                "role": role,
                "label": ROLE_LABELS.get(role, role),
                **(bindings.get(role) or {
                    "provider": "", "model": "", "thinking_intensity": None,
                }),
            }
            for role in AGENT_MODEL_ROLES
        ],
        "intensities": list(INTENSITIES),
    }


# ══════════════════════════════════════════════════
# Token 用量统计（用户自助 + 超管平台视图）
# ══════════════════════════════════════════════════


def _usage_days(days: int) -> int:
    """时间窗口：0=全部，其余钳位 1~3650 天。"""
    try:
        return max(0, min(int(days), 3650))
    except (TypeError, ValueError):
        return 30


@app.get("/api/my/token-usage")
async def my_token_usage(
    days: int = 30,
    current_user: dict = Depends(get_current_user),
):
    """当前用户的模型 Token 用量汇总。"""
    from core.token_usage import user_usage_summary

    return await asyncio.to_thread(
        user_usage_summary, int(current_user["id"]), _usage_days(days),
    )


@app.get("/api/superadmin/token-usage")
async def superadmin_token_usage(
    days: int = 30,
    current_user: dict = Depends(get_current_user),
):
    """平台级模型 Token 用量汇总（按用户/配置/模型分解）。"""
    _require_superadmin(current_user)
    from core.token_usage import platform_usage_summary

    return await asyncio.to_thread(platform_usage_summary, _usage_days(days))


@app.put("/api/agent-model-bindings")
async def put_my_agent_model_bindings(
    data: AgentModelBindingsPayload,
    current_user: dict = Depends(get_current_user),
):
    """整体保存 Agent 模型分工；绑定值校验限于当前用户作用域内可用配置。"""
    user_id = int(current_user["id"])
    invalid_role = next((r for r in data.bindings if r not in AGENT_MODEL_ROLES), None)
    if invalid_role:
        raise HTTPException(
            status_code=422, detail=f"未知的 Agent 角色: {invalid_role}",
        )
    to_upsert = {
        role: binding for role, binding in data.bindings.items() if binding is not None
    }
    if to_upsert:
        scope = _owner_scope(current_user)
        available: dict[str, set[str]] = {}
        for item in await asyncio.to_thread(active_llm_providers, **scope):
            available[str(item.get("runtime_key") or item["provider"])] = {
                str(m) for m in (item.get("models") or [])
            }
        for role, binding in to_upsert.items():
            models = available.get(binding.provider)
            if models is None:
                raise HTTPException(
                    status_code=422,
                    detail=f"角色 {role} 绑定的供应商 {binding.provider} 未启用或不存在",
                )
            if binding.model not in models:
                raise HTTPException(
                    status_code=422,
                    detail=f"角色 {role} 绑定的模型 {binding.model} 不在供应商可用模型列表中",
                )
    for role, binding in data.bindings.items():
        if binding is None:
            await asyncio.to_thread(clear_agent_model_binding, user_id, role)
        else:
            await asyncio.to_thread(
                set_agent_model_binding,
                user_id, role, binding.provider, binding.model,
                binding.thinking_intensity,
            )
    bindings = await asyncio.to_thread(get_agent_model_bindings, user_id)
    return {"bindings": bindings}


# ══════════════════════════════════════════════════
# 嵌入模型管理（保留旧接口；LLM 已迁移到 model-providers）
# ══════════════════════════════════════════════════

@app.get("/api/superadmin/model-configs")
async def superadmin_model_configs(
    category: str | None = None,
    current_user: dict = Depends(get_current_user),
):
    _require_superadmin(current_user)
    if category not in {None, "embedding"}:
        raise HTTPException(
            status_code=422,
            detail="LLM 配置已迁移到 /api/superadmin/model-providers；category 仅支持 embedding",
        )
    configs = await asyncio.to_thread(list_embedding_configs)
    return {"configs": configs}


@app.post("/api/superadmin/model-configs", status_code=status.HTTP_201_CREATED)
async def superadmin_create_model_config(
    data: EmbeddingConfigPayload,
    current_user: dict = Depends(get_current_user),
):
    _require_superadmin(current_user)
    payload = _embedding_payload(data)
    try:
        config = await asyncio.to_thread(create_embedding_config, payload, current_user["id"])
        rag_status = await _reload_embedding_after_change(config["category"])
        return {"config": config, "rag_status": rag_status}
    except ModelRegistryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.put("/api/superadmin/model-configs/{config_id}")
async def superadmin_update_model_config(
    config_id: int,
    data: EmbeddingConfigPayload,
    current_user: dict = Depends(get_current_user),
):
    _require_superadmin(current_user)
    payload = _embedding_payload(data)
    try:
        config = await asyncio.to_thread(
            update_embedding_config, config_id, payload, current_user["id"],
        )
        rag_status = await _reload_embedding_after_change(config["category"])
        return {"config": config, "rag_status": rag_status}
    except ModelRegistryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.delete("/api/superadmin/model-configs/{config_id}")
async def superadmin_delete_model_config(
    config_id: int,
    current_user: dict = Depends(get_current_user),
):
    _require_superadmin(current_user)
    existing = await asyncio.to_thread(get_embedding_config, config_id)
    if existing is None:
        raise HTTPException(status_code=404, detail="模型 API 配置不存在")
    try:
        await asyncio.to_thread(delete_embedding_config, config_id, current_user["id"])
        rag_status = await _reload_embedding_after_change(existing["category"])
        return {"message": "模型 API 配置已删除", "rag_status": rag_status}
    except ModelRegistryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/", response_class=HTMLResponse)
@app.get("/index.html", response_class=HTMLResponse)
async def index():
    # Vite production build takes precedence.  The legacy page remains a
    # temporary fallback so deployments stay usable until their first build.
    html_path = _PROJECT_ROOT / "webui" / "dist" / "index.html"
    if not html_path.is_file():
        html_path = _PROJECT_ROOT / "frontend" / "index.html"
    if html_path.is_file():
        return HTMLResponse(
            html_path.read_text(encoding="utf-8"),
            headers={"Cache-Control": "no-store, max-age=0"},
        )
    return HTMLResponse("<h1>前端页面未找到</h1>", status_code=404)


@app.get("/session_state.js")
async def session_state_js():
    js_path = _PROJECT_ROOT / "frontend" / "session_state.js"
    if js_path.is_file():
        return FileResponse(
            js_path,
            media_type="application/javascript",
            headers={"Cache-Control": "no-store, max-age=0"},
        )
    return Response(status_code=404)


@app.get("/api_client.js")
async def api_client_js():
    js_path = _PROJECT_ROOT / "frontend" / "api_client.js"
    return FileResponse(
        js_path,
        media_type="application/javascript",
        headers={"Cache-Control": "no-store, max-age=0"},
    )


@app.get("/agent_transport.js")
async def agent_transport_js():
    js_path = _PROJECT_ROOT / "frontend" / "agent_transport.js"
    return FileResponse(
        js_path,
        media_type="application/javascript",
        headers={"Cache-Control": "no-store, max-age=0"},
    )


@app.get("/iconpark-icons.js")
async def iconpark_icons_js():
    js_path = _PROJECT_ROOT / "frontend" / "iconpark-icons.js"
    if js_path.is_file():
        return FileResponse(
            js_path,
            media_type="application/javascript",
            headers={"Cache-Control": "no-store, max-age=0"},
        )
    return Response(status_code=404)


@app.get("/logo2.png")
async def light_logo():
    return FileResponse(
        _PROJECT_ROOT / "webui" / "src" / "logo2.png",
        media_type="image/png",
        headers={"Cache-Control": "public, max-age=3600"},
    )


@app.get("/logored.png")
async def dark_logo():
    return FileResponse(
        _PROJECT_ROOT / "webui" / "src" / "logored.png",
        media_type="image/png",
        headers={"Cache-Control": "public, max-age=3600"},
    )


@app.get("/api/knowledge/status")
async def knowledge_status(current_user: dict = Depends(get_current_user)):
    """Return safe status for the shared, read-only `.RAG` corpus."""
    del current_user
    return get_rag_service(_PROJECT_ROOT).status()


class KnowledgeSearchRequest(BaseModel):
    query: str = Field(min_length=1, max_length=2000)
    top_k: int = Field(default=5, ge=1, le=10)


@app.post("/api/knowledge/search")
async def knowledge_search(req: KnowledgeSearchRequest, current_user: dict = Depends(get_current_user)):
    del current_user
    rag = get_rag_service(_PROJECT_ROOT)
    if not rag.available:
        raise HTTPException(status_code=503, detail=rag.error or "知识库不可用")
    try:
        return {"results": await rag.search(req.query, req.top_k)}
    except Exception as exc:
        # RAG 是可选子系统：检索失败不应把内部 traceback 直接抛给浏览器，
        # 同时必须留下完整服务端日志，便于定位上游 Embedding/Milvus 问题。
        logger.exception("本地知识库检索失败")
        raise HTTPException(
            status_code=503,
            detail=f"本地知识库检索失败，请稍后重试或同步索引：{exc}",
        ) from exc


@app.post("/api/knowledge/reindex")
async def knowledge_reindex(current_user: dict = Depends(get_current_user)):
    del current_user
    rag = get_rag_service(_PROJECT_ROOT)
    if not rag.available:
        # 初始化失败后允许用户通过“重建索引”直接重试，无需重启整个 API。
        await rag.restart()
    if not rag.available:
        raise HTTPException(status_code=503, detail=rag.error or "知识库不可用")
    return await rag.sync()


# ══════════════════════════════════════════════════
#  新版多会话 API
# ══════════════════════════════════════════════════

@app.post("/api/session/start")
async def session_start(req: MissionStartRequest, current_user: dict = Depends(get_current_user)):
    """创建并启动新会话。"""
    try:
        get_workspace_service().ensure_capacity()
    except WorkspaceCapacityError as exc:
        raise HTTPException(status_code=507, detail=str(exc)) from exc
    model_field = (req.model or "").strip()
    # 校验范围限定为当前用户可用的模型池（普通用户=私有配置；超管=平台+私有）。
    enabled_configs = await asyncio.to_thread(
        active_llm_providers, **_owner_scope(current_user),
    )
    enabled_keys = {item["runtime_key"] for item in enabled_configs}
    if req.provider not in enabled_keys:
        raise HTTPException(
            status_code=422,
            detail=f"模型配置未启用或不在你的可用模型池中：{req.provider}",
        )
    enabled_entry = next(
        (item for item in enabled_configs if item.get("runtime_key") == req.provider),
        None,
    )
    enabled_models = list((enabled_entry or {}).get("models") or [])
    thinking_intensity = (req.thinking_intensity or "medium").strip().lower()
    if model_field in {"Low", "Min", "Max"}:
        # workbench / CLI 脚本把思考级别放进 model 字段：映射为该配置对应
        # 档位的具体模型（Min=首个、Max=第二、Low=第三，缺失顺延首个），
        # 并按 CLI 时代语义推导思考强度。
        idx = {"Min": 0, "Max": 1, "Low": 2}[model_field]
        model_key = (
            enabled_models[idx] if len(enabled_models) > idx
            else (enabled_models[0] if enabled_models else "")
        )
        thinking_intensity = {"Low": "off", "Min": "medium", "Max": "high"}[model_field]
    elif not model_field:
        # 未显式选择具体模型：解析为该供应商配置的默认（首个启用）模型，
        # 落库真实模型名让会话展示不退回"默认模型"兜底文案。
        model_key = str((enabled_entry or {}).get("model_name") or "")
    else:
        model_key = model_field
    # target 可以是直接输入的网络目标，也可以是上传文件返回的路径。
    # 当 attachment_target 存在时，target 明确表示网络授权目标，附件只
    # 作为本地分析对象传入 run_mission，二者不再互相覆盖。
    attachment_target = _normalize_uploaded_target(req.attachment_target) if req.attachment_target else None
    authorized_target = _normalize_user_authorized_target(req.target)
    execution_target = attachment_target or authorized_target
    if attachment_target:
        try:
            target_spec = normalize_target(authorized_target)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=f"授权目标无效：{exc}") from exc
        if target_spec.kind != "network":
            raise HTTPException(status_code=422, detail="上传附件并填写授权目标时，授权目标必须是 IP、IP:端口或主机名")
    async with _session_creation_lock:
        fingerprint = (
            current_user["id"], authorized_target, execution_target, req.goal.strip(),
            req.provider, model_key, req.source_session_id or "",
            bool(req.c2_approved),
        )
        now = time.monotonic()
        # 清除过期请求指纹，限制内存增长。
        for key, (created_at, _) in tuple(_recent_session_creations.items()):
            if now - created_at > _DUPLICATE_SESSION_WINDOW_SECONDS:
                _recent_session_creations.pop(key, None)
        duplicate = _recent_session_creations.get(fingerprint)
        if duplicate and now - duplicate[0] <= _DUPLICATE_SESSION_WINDOW_SECONDS:
            return {"session_id": duplicate[1], "status": "existing"}
        # 检查用户并发上限
        user_session_count = sum(
            1 for ctx in _active_sessions.values() if ctx.user_id == current_user["id"]
        )
        if user_session_count >= MAX_CONCURRENT_SESSIONS_PER_USER:
            raise HTTPException(
                status_code=429,
                detail=f"并发会话数已达上限 ({MAX_CONCURRENT_SESSIONS_PER_USER})，请关闭部分会话后重试",
            )

        # 生成 session_id 并创建 SessionContext
        session_id = uuid.uuid4().hex[:16]
        ctx = SessionContext(
            session_id=session_id,
            user_id=current_user["id"],
            input_queue=asyncio.Queue(maxsize=128),
        )

        # 注册到活跃会话
        _active_sessions[session_id] = ctx
        _recent_session_creations[fingerprint] = (now, session_id)

    # 持久化到 DB（传入 API 层生成的 session_id；run_mode 写入 target_info
    # 作为会话模式标识——零 schema 变更，前端据此显示 FAST 徽章）
    run_mode = (req.mode or "standard").strip().lower()
    workspace_id = get_workspace_service().workspace_id(current_user["id"], session_id)
    try:
        await ps.submit([
            session_create_operation(
                session_id, user_id=current_user["id"], target=authorized_target,
                goal=req.goal, provider=req.provider, model=model_key,
                title=f"[{session_id[:8]}] 安全测试任务",
                thinking_intensity=thinking_intensity,
            ),
            target_info_operation(session_id, {
                "authorized_target": authorized_target,
                "attachment_target": attachment_target or "",
                "run_mode": run_mode,
                "mission_mode": str(req.mission_mode or "").strip(),
                "auto_scope_expand": bool(req.auto_scope_expand),
                "c2_approved": bool(req.c2_approved),
                # 处置/提权授权：续跑（resume / 追问）必须沿用创建时的值，
                # 否则续跑会把授权丢掉（Agent 无法重新申请）。
                "containment_approved": req.containment_approved,
                "root_privilege_approved": bool(req.root_privilege_approved),
                "fast_summary": bool(req.fast_summary),
                "token_soft_budget": int(req.token_soft_budget or 0),
            }),
            session_update_operation(
                session_id, workspace_id=workspace_id, workspace_version=2,
                resume_status="fresh", checkpoint_seq=0,
            ),
        ], wait=True)
    except Exception as exc:
        async with _session_creation_lock:
            if _active_sessions.get(session_id) is ctx:
                _active_sessions.pop(session_id, None)
            if _recent_session_creations.get(fingerprint, (None, None))[1] == session_id:
                _recent_session_creations.pop(fingerprint, None)
        raise HTTPException(status_code=503, detail="会话持久化暂不可用，请稍后重试") from exc

    # 构建 session-aware callback
    callback = _make_session_callback(session_id, ctx)

    # "再打一次"：构建前次任务上下文（静默降级，失败不阻塞启动）
    initial_context = None
    if req.source_session_id:
        initial_context = await asyncio.to_thread(
            _build_initial_context, req.source_session_id, current_user["id"],
        )

    # 推送启动事件
    callback("mission_start", target=authorized_target, goal=req.goal,
             attachment_target=attachment_target or "",
             provider=req.provider, model=model_key,
             qwen_tool_call_mode=req.qwen_tool_call_mode,
             thinking_intensity=thinking_intensity)

    # 创建后台任务
    task = asyncio.create_task(
        _run_and_cleanup(session_id, ctx, execution_target, req.goal, model_key, req.provider, callback,
                         initial_context=initial_context, nss_context=req.nss_context,
                         slab_context=req.slab_context,
                         thinking_intensity=thinking_intensity,
                         qwen_tool_call_mode=req.qwen_tool_call_mode,
                         authorized_target=(authorized_target if attachment_target else None),
                         run_mode=run_mode,
                     mission_mode=str(req.mission_mode or "").strip(),
                     auto_scope_expand=bool(req.auto_scope_expand),
                     c2_approved=bool(req.c2_approved),
                     containment_approved=req.containment_approved,
                     root_privilege_approved=bool(req.root_privilege_approved),
                     target_auth=(req.target_auth or None),
                     fast_summary=bool(req.fast_summary),
                         token_soft_budget=int(req.token_soft_budget or 0))
    )
    ctx.task = task

    return {"session_id": session_id, "status": "started"}


@app.get("/api/session/{session_id}/stream")
async def session_stream(
    session_id: str,
    after_seq: int = 0,
    current_user: dict = Depends(get_current_user),
):
    """会话 SSE 事件流。"""
    await _verify_session_owner(session_id, current_user["id"])
    ctx = _active_sessions.get(session_id) or _terminal_contexts.get(session_id)
    if ctx is None:
        raise HTTPException(status_code=404, detail="会话不存在或已结束")
    return StreamingResponse(
        _session_event_generator(session_id, ctx, after_seq),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
    )


async def _is_terminal_session(session_id: str) -> bool:
    """会话是否已处于终态（completed/failed/cancelled）。"""
    try:
        session = await asyncio.to_thread(session_store.get_session, session_id)
    except Exception:
        return False
    return bool(session) and session.get("status") in {
        "completed", "failed", "cancelled",
    }


def _build_qa_brief(mission: Any) -> str:
    """无对话状态快照时的素材简报：从权威 MissionState 拼复盘上下文。"""
    lines = [
        "（本任务早于问答快照功能，以下为任务结构化状态简报，请据此回答提问）",
        f"目标：{mission.target}",
        f"任务：{mission.goal}",
        f"模式：{mission.mission_mode}；结果：success={mission.success}，"
        f"flag={mission.flag or '未获取'}",
    ]
    if mission.plan_items:
        lines.append("计划项：")
        for item in mission.plan_items[-10:]:
            lines.append(
                f"- {item.get('id')} [{item.get('status')}] "
                f"{str(item.get('content') or '')[:120]}"
            )
    facts = mission.facts or []
    if facts:
        lines.append("关键事实（最近 10 条）：")
        for fact in facts[-10:]:
            lines.append(f"- {str(getattr(fact, 'content', fact))[:300]}")
    evidences = mission.evidence_records or []
    if evidences:
        lines.append(f"证据原文（共 {len(evidences)} 条，最近 8 条）：")
        for r in evidences[-8:]:
            lines.append(
                f"- [{getattr(r, 'source', '?')}/{getattr(r, 'kind', '?')}] "
                f"{str(getattr(r, 'summary', '') or '')[:1500]}"
            )
    chain = mission.attack_chain or []
    if chain:
        lines.append("攻击步骤（最近 6 步）：")
        for step in chain[-6:]:
            lines.append(
                f"- {str(getattr(step, 'objective', '') or step)[:150]}："
                f"{str(getattr(step, 'report', '') or '')[:600]}"
            )
    return "\n".join(lines)


async def _run_post_mission_qa(session_id: str, question: str, user_id: int) -> None:
    """终态会话的只读复盘问答：恢复调度者上下文，单轮回答并落库。

    模型为新建实例（任务收尾已清零 token 累计，QA 计量从零起算）；对话
    状态优先从 ``mission/agent_state-{role}.json`` 快照恢复（run_mission
    收尾保存），无快照时用素材简报兜底。工作区问答期间 pin 防回收。
    """
    ctx = _terminal_contexts.get(session_id)
    if ctx is None:
        ctx = SessionContext(
            session_id=session_id, user_id=user_id, input_queue=asyncio.Queue(),
        )
        _terminal_contexts[session_id] = ctx
    callback = _make_session_callback(session_id, ctx)
    ws_service = get_workspace_service()
    workspace = None
    try:
        session_row = await asyncio.to_thread(session_store.get_session, session_id)
        raw_info = (session_row or {}).get("target_info")
        if isinstance(raw_info, str):
            try:
                raw_info = json.loads(raw_info)
            except (json.JSONDecodeError, TypeError):
                raw_info = {}
        run_mode = str((raw_info or {}).get("run_mode") or "standard")
        role = "captain" if run_mode == "fast" else "orchestrator"
        store = MissionStore.for_session(session_id, base_dir=_sessions_dir)
        mission = await asyncio.to_thread(store.load)
        if mission is None:
            callback("error", message="任务状态文件缺失，无法进行复盘问答。")
            return

        provider = str((session_row or {}).get("provider") or "deepseek")
        model_name = str((session_row or {}).get("model") or "")
        thinking = str((session_row or {}).get("thinking_intensity") or "medium")
        runtime = RuntimeConfig.from_env(user_id=user_id)
        model = create_model(
            provider=provider,
            model=model_name,
            thinking_intensity=thinking,
            temperature=None,
            config=runtime,
        )
        set_usage_context(model, user_id, session_id, role)

        # 恢复对话状态快照（无快照走素材简报兜底）
        agent_state: AgentState | None = None
        state_path = ws_service.mission_dir(user_id, session_id) / f"agent_state-{role}.json"
        if state_path.is_file():
            try:
                raw = await asyncio.to_thread(
                    state_path.read_text, encoding="utf-8",
                )
                agent_state = AgentState.model_validate_json(raw)
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "问答状态快照恢复失败（%s），走素材简报兜底: %s", state_path, exc,
                )
                agent_state = None

        try:
            workspace = await ws_service.get(user_id, session_id)
            await ws_service.pin(user_id, session_id)
        except Exception as exc:  # noqa: BLE001 - 工作区不可用不阻断纯记忆问答
            logger.warning("问答工作区获取失败（继续无 offloader 问答）: %s", exc)
            workspace = None

        question_text = question
        if agent_state is None:
            brief = await asyncio.to_thread(_build_qa_brief, mission)
            question_text = f"{brief}\n\n操作员提问：{question}"
        inputs = UserMsg(name="user", content=question_text)

        if role == "captain":
            agent = create_fast_captain_agent(
                model=model, experts={}, mission=mission, store=store,
                event_callback=callback, target=mission.target,
                workdir=str(ws_service.workspace_dir(user_id, session_id)),
                timeout=60, max_iters=6, qa_readonly=True,
                offloader=workspace, state=agent_state,
            )
        else:
            agent = create_orchestrator_agent(
                model=model,
                recon_agent=SimpleNamespace(name="Ethan - 网络侦察专家"),
                attack_agent=SimpleNamespace(name="Mike - Web 渗透专家"),
                reserve_agent=SimpleNamespace(name="Ryan - 逆向程序专家"),
                mission=mission,
                store=store,
                event_callback=callback,
                max_iters=6,
                qa_readonly=True,
                offloader=workspace,
                state=agent_state,
                workspace_root=(
                    str(ws_service.workspace_dir(user_id, session_id))
                    if workspace is not None else None
                ),
            )
        # 流式去重：run_interruptible_agent_reply 已经把回复经 text_start/
        # delta/end 流式推送并落库；只有流式未产出任何文本时，才把最终
        # 返回值以一条 message 兜底落库，避免同一回答出现两次。
        streamed = {"saw_text": False}

        def qa_on_event(event_type: str, **payload: Any) -> None:
            if event_type in ("text_delta", "text_end") and str(
                payload.get("delta") or payload.get("full_text")
                or payload.get("content") or ""
            ).strip():
                streamed["saw_text"] = True
            callback(event_type, **payload)

        result = await run_interruptible_agent_reply(
            agent,
            inputs,
            prefix=f"[{str(agent.name).split(' ')[0]}] ",
            on_event=qa_on_event,
        )
        getter = getattr(result, "get_text_content", None)
        text = ""
        if callable(getter):
            try:
                text = (getter() or "").strip()
            except Exception:  # noqa: BLE001
                text = ""
        if not streamed["saw_text"]:
            if text:
                callback("message", content=text, agent=agent.name)
            else:
                callback("error", message="追问未获得回答，请调整问题后重试。")
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 - 问答失败不影响会话与其余功能
        logger.exception("终态追问处理失败: %s", exc)
        try:
            callback("error", message=f"追问处理失败：{exc}")
        except Exception:  # noqa: BLE001
            pass
    finally:
        if workspace is not None:
            try:
                await ws_service.unpin(user_id, session_id)
                await ws_service.close_one(user_id, session_id)
            except Exception:  # noqa: BLE001
                pass


async def _start_post_mission_qa(
    session_id: str, content: str, current_user: dict,
) -> dict:
    """终态会话的复盘问答入口：落库提问并启动只读问答任务。"""
    prior = _terminal_contexts.get(session_id)
    if prior is not None and prior.qa_task is not None and not prior.qa_task.done():
        raise HTTPException(status_code=409, detail="上一条追问还在回答中，请稍候")
    user_id = current_user["id"]
    seq = await _write_session_message(
        session_id, "user", content, "user_message", "user",
    )
    event = {
        "type": "user_message", "session_id": session_id,
        "content": content, "agent": "user", "seq": seq,
    }
    if prior is not None:
        _publish_session_event(prior, event)
    ctx = prior or SessionContext(
        session_id=session_id, user_id=user_id, input_queue=asyncio.Queue(),
    )
    _terminal_contexts[session_id] = ctx
    ctx.last_user_content = content
    ctx.qa_task = asyncio.create_task(
        _run_post_mission_qa(session_id, content, user_id),
        name=f"qa:{session_id}",
    )
    return {"status": "qa_accepted"}


async def _start_continuation_run(
    session_id: str, content: str, current_user: dict,
) -> dict:
    """对话式续跑：终态会话收到新消息 → 重开任务并再跑一轮。

    与复盘问答（`:func:_start_post_mission_qa`，只读、工具面清空）的区别是这里
    **真的执行**：任务由 main.run_mission 的 continuation 分支重开终态，本轮指令
    经 steering 队列前置进首条指令，然后走与 resume 完全相同的执行路径。会话因此
    表现为「多轮任务」：每轮都以 complete_mission 收尾，但可以继续对话推进。
    """
    session = await _verify_session_owner(session_id, current_user["id"])
    if session_id in _active_sessions:
        raise HTTPException(status_code=409, detail="会话正在运行中")
    summary = _workspace_summary(
        get_workspace_service(), current_user["id"], session_id,
    )
    if (summary or {}).get("resume_status") == "uncertain":
        raise HTTPException(
            status_code=409,
            detail="会话存在未确认的不确定动作，请先确认或放弃后重试",
        )

    target_info: dict[str, Any] = {}
    raw_target_info = session.get("target_info")
    if raw_target_info:
        try:
            parsed = json.loads(raw_target_info) if isinstance(raw_target_info, str) else raw_target_info
            if isinstance(parsed, dict):
                target_info = parsed
        except (TypeError, ValueError, json.JSONDecodeError):
            target_info = {}
    target = session.get("target") or ""
    authorized_target = str(target_info.get("authorized_target") or target or "")
    attachment_target = str(target_info.get("attachment_target") or "").strip() or None
    execution_target = _normalize_uploaded_target(attachment_target) if attachment_target else target
    goal = session.get("goal") or ""

    seq = await _write_session_message(session_id, "user", content, "user_message", "user")
    ctx = SessionContext(
        session_id=session_id, user_id=current_user["id"], input_queue=asyncio.Queue(),
    )
    # 本轮指令前置到 steering 队列：main.py 在构造首条指令时消费它。
    ctx.steering_state = {"pending": content, "processed": False, "queue": [content]}
    ctx.last_user_content = content
    _active_sessions[session_id] = ctx
    _publish_session_event(ctx, {
        "type": "user_message", "session_id": session_id,
        "content": content, "seq": seq,
    })

    callback = _make_session_callback(session_id, ctx)
    callback(
        "mission_resume", target=authorized_target, goal=goal,
        attachment_target=attachment_target or "",
    )
    # 投影侧重开：status/phase 必须同步回运行中，否则列表仍显示"已完成"，
    # 且 cancel_session 会因 phase 是终态而拒绝停止（停止按钮点了也白点）。
    reopened_phase = (
        "ir_identification"
        if str(target_info.get("mission_mode") or "").strip() == "incident_response"
        else "analysis"
    )
    try:
        await asyncio.to_thread(
            session_store.mark_session_reopened,
            session_id,
            phase=reopened_phase,
        )
    except Exception:  # noqa: BLE001 - 投影失败不阻断续跑，启动收敛会兜底
        logger.exception("续跑投影重开失败: %s", session_id)

    run_mode = str(target_info.get("run_mode") or "standard").strip().lower() or "standard"
    # 对话记忆：收尾时 run_mission 把主调度智能体的 AgentState 序列化在
    # mission/agent_state-{role}.json。续跑若能恢复它，模型既记得任务事实、
    # 也记得刚才聊过什么；恢复失败只退化为「任务记忆」，不影响执行。
    restored_agent_state = None
    role_key = "captain" if run_mode == "fast" else "orchestrator"
    try:
        state_path = get_workspace_service().mission_dir(
            current_user["id"], session_id,
        ) / f"agent_state-{role_key}.json"
        if state_path.is_file():
            raw_state = await asyncio.to_thread(state_path.read_text, encoding="utf-8")
            restored_agent_state = AgentState.model_validate_json(raw_state)
    except Exception:  # noqa: BLE001
        logger.warning("续跑对话快照恢复失败，退化为仅任务记忆: %s", session_id)

    task = asyncio.create_task(
        _run_and_cleanup(
            session_id, ctx, execution_target, goal,
            session.get("model") or "Min", session.get("provider") or "deepseek", callback,
            resume=True, continuation=True,
            restored_agent_state=restored_agent_state,
            thinking_intensity=str(session.get("thinking_intensity") or "medium"),
            authorized_target=(authorized_target if attachment_target else None),
            run_mode=run_mode,
            mission_mode=str(target_info.get("mission_mode") or "").strip(),
            auto_scope_expand=bool(target_info.get("auto_scope_expand", False)),
            # 处置/提权授权沿用创建时的值（续跑不可补授权）
            containment_approved=target_info.get("containment_approved"),
            root_privilege_approved=bool(target_info.get("root_privilege_approved", False)),
            fast_summary=bool(target_info.get("fast_summary", True)),
            token_soft_budget=int(target_info.get("token_soft_budget") or 0),
        ),
        name=f"continuation:{session_id}",
    )
    ctx.task = task
    return {"status": "turn_accepted"}


@app.post("/api/session/{session_id}/message")
async def send_message(session_id: str, msg: ChatMessage, current_user: dict = Depends(get_current_user)):
    """向指定会话发送用户消息——支持审批决策、运行时追加指令（steering）与终态后追问。"""
    await _verify_session_owner(session_id, current_user["id"])
    ctx = _active_sessions.get(session_id)
    content = msg.content.strip()
    if ctx is None:
        # 终态会话：对话式续跑（重开任务再打一轮）。只读问答保留在
        # _start_post_mission_qa，供显式复盘入口调用。
        if await _is_terminal_session(session_id):
            return await _start_continuation_run(session_id, content, current_user)
        raise HTTPException(status_code=404, detail="会话不存在或已结束")

    # ── 审批决策 ──
    if content in {"批准", "补充侦察", "拒绝"}:
        # approval_required 通过 SSE 发出后，持久化服务才异步投影到 SQLite。
        # 自动审批客户端会在收到 SSE 的同一轮立即回传，不能因 SQLite 尚未提交
        # 而误判为“已处理”。活跃会话的内存态是实时权威，SQLite 仅用于恢复。
        if ctx.approval_decision_submitted or ctx.pending_approval_request is None:
            return {"status": "approval_already_resolved"}
        ctx.approval_decision_submitted = True
    else:
        # P4：忽略与上一条完全相同的连续重复指令（前端双击/重试导致），
        # 避免重复注入 steering、重复取消 Agent 任务。
        if ctx.last_user_content == content:
            return {"status": "duplicate", "message": "已忽略与上一条相同的重复消息"}
        ctx.last_user_content = content

    # 持久化消息
    seq = await _write_session_message(session_id, "user", content, "user_message", "user")
    event = {
        "type": "user_message",
        "session_id": session_id,
        "content": msg.content,
        "seq": seq,
    }
    _publish_session_event(ctx, event)

    # ── 运行时追加指令（非审批消息 + 会话活跃 → 中断 Agent 并注入） ──
    if ctx.task and not ctx.task.done() and content not in {"批准", "补充侦察", "拒绝"}:
        steering_queue = ctx.steering_state.setdefault("queue", [])
        steering_queue.append(content)
        ctx.steering_state["pending"] = steering_queue[0]
        ctx.steering_state["processed"] = False
        # reply/task 名称由 stream_agent_reply / run_interruptible_agent_reply
        # 统一命名。优先向正在工作的子 Agent 回执，而非只显示指挥智能体。
        working_agents: list[str] = []
        for agent_task in tuple(ctx.agent_tasks):
            if agent_task.done():
                continue
            task_name = agent_task.get_name()
            if task_name.startswith("agent-reply:"):
                name = task_name.removeprefix("agent-reply:")
            elif task_name.startswith("agent-call:"):
                name = task_name.removeprefix("agent-call:")
            else:
                continue
            if name and name not in working_agents:
                working_agents.append(name)
        child_agents = [name for name in working_agents if name != "Orchestrator"]
        acknowledgement_agents = child_agents or (["Orchestrator"] if working_agents else [])
        # 取消所有 Agent reply task（含 Orchestrator 自身）：让主循环感知中断后
        # 将用户指令作为新一轮输入注入。dispatch_* 工具内的 _check_steering 是
        # 快速路径（若中断恰好落在工具内则就地注入），主循环负责兜底注入。
        # 根据 AgentScope 的中断语义，这里只取消承载 reply_stream 的 task；
        # 不在 HTTP 请求中等待嵌套 Agent/工具完全收尾，避免下一条情报被卡住。
        # run_mission 的 finally 仍会在任务结束时等待并回收全部 task/进程组。
        interrupted = interrupt_agent_tasks(ctx.agent_tasks)
        ack_seq = await _write_session_message(
            session_id, "system", "新情报已接收：正在中断当前步骤并交给行动指挥处理。",
            "steering_received", "system",
        )
        ack = {
            "type": "steering_received",
            "session_id": session_id,
            "content": "新情报已接收：正在中断当前步骤并交给行动指挥处理。",
            "seq": ack_seq,
        }
        _publish_session_event(ctx, ack)
        # 这不是伪造模型推理，而是执行层对“当前实际工作者已接收中断”的
        # 明确回执；每条同样持久化，刷新会话后仍可辨认情报交给了谁。
        for agent_name in acknowledgement_agents:
            agent_seq = await _write_session_message(
                session_id, "agent",
                "已接收操作员的新情报，当前步骤已中断；正在将上下文交回行动指挥重新规划。",
                "agent_acknowledged", agent_name,
            )
            agent_ack = {
                "type": "agent_acknowledged",
                "session_id": session_id,
                "agent": agent_name,
                "content": "已接收操作员的新情报，当前步骤已中断；正在将上下文交回行动指挥重新规划。",
                "seq": agent_seq,
            }
            _publish_session_event(ctx, agent_ack)
        return {
            "status": "steering",
            "interrupted_tasks": interrupted,
            "queued_messages": len(steering_queue),
            "message": "已请求中断当前 Agent，并将新情报加入调度队列",
        }

    queue_content = msg.content
    if content in {"批准", "补充侦察", "拒绝"} and msg.approval_selection:
        queue_content = json.dumps(
            {"decision": content, **msg.approval_selection},
            ensure_ascii=False,
        )
    await ctx.input_queue.put(queue_content)
    return {"status": "sent"}


@app.get("/api/sessions")
async def list_sessions(
    status_filter: str | None = None,
    limit: int = 30,
    offset: int = 0,
    current_user: dict = Depends(get_current_user),
):
    """列出用户所有会话。"""
    page_size = max(1, min(limit, 100))
    page_offset = max(0, offset)
    # 多读取一条来判断是否还有下一页，避免每次滚动都做 COUNT(*)。
    sessions = await asyncio.to_thread(
        lambda: session_store.list_sessions(
            current_user["id"], status=status_filter, limit=page_size + 1, offset=page_offset,
        )
    )
    has_more = len(sessions) > page_size
    sessions = sessions[:page_size]
    # 为活跃会话添加实时状态标记
    runtime = RuntimeConfig.from_env()
    for s in sessions:
        s["is_live"] = s["id"] in _active_sessions
        _attach_model_metadata(s, runtime)
        # 列表行与详情接口保持一致：把 target_info JSON 字符串解析为对象，
        # 供前端读取 run_mode（顶栏模式徽章/列表 ⚡FAST 徽章）等字段。
        raw_info = s.get("target_info")
        if isinstance(raw_info, str):
            try:
                s["target_info"] = json.loads(raw_info)
            except (json.JSONDecodeError, TypeError):
                s["target_info"] = {}
    return {
        "sessions": sessions,
        "has_more": has_more,
        "next_offset": page_offset + len(sessions),
    }


@app.get("/api/session/{session_id}")
async def get_session_detail(session_id: str, current_user: dict = Depends(get_current_user)):
    """获取会话详情。"""
    session = await _verify_session_owner(session_id, current_user["id"])
    # 标记会话是否仍在活跃
    session["is_live"] = session_id in _active_sessions
    _attach_model_metadata(session)
    report_path = _reports_dir / f"{session_id}.pdf"
    # PDF 允许按需渲染（见 download_session_report）：已有预生成文件，
    # 或 MissionState 携带 summary（现场渲染）都视为可下载。
    session["report_available"] = report_path.is_file()
    if session["report_available"]:
        session["report_url"] = f"/api/session/{session_id}/report"
    # 尝试读取 MissionState JSON 文件获取更多详情
    session_file = _sessions_dir / f"{session_id}.json"
    if session_file.is_file():
        try:
            mission_data = await asyncio.to_thread(
                lambda: json.loads(session_file.read_text(encoding="utf-8")),
            )
            session["mission_state"] = mission_data
            session["markdown_available"] = bool(
                (mission_data.get("summary") or "").strip()
            )
            if session["markdown_available"]:
                session["markdown_url"] = (
                    f"/api/session/{session_id}/report/markdown"
                )
                if not session["report_available"]:
                    session["report_available"] = True
                    session["report_url"] = f"/api/session/{session_id}/report"
        except (json.JSONDecodeError, OSError):
            pass
    # 解析 target_info（如果存在）
    if session.get("target_info"):
        try:
            session["target_info"] = json.loads(session["target_info"])
        except (json.JSONDecodeError, TypeError):
            session["target_info"] = {}
    else:
        session["target_info"] = {}
    target_info = session["target_info"]
    nested_target = target_info.pop("target_info", None)
    if isinstance(nested_target, dict):
        target_info.update(nested_target)
    nested_phase = target_info.pop("phase_change", None)
    if isinstance(nested_phase, dict) and nested_phase.get("phase"):
        target_info["phase"] = nested_phase["phase"]
    nested_flag = target_info.pop("flag_found", None)
    if isinstance(nested_flag, dict):
        old_flag = nested_flag.get("flag") or nested_flag.get("content")
        if old_flag:
            target_info["flag"] = old_flag
    target_info.setdefault("target", session.get("target", ""))
    target_info.setdefault("goal", session.get("goal", ""))
    target_info.setdefault("phase", session.get("phase", ""))
    if mission_state := (session.get("mission_state") or {}):
        target_info.setdefault("mission_mode", mission_state.get("mission_mode", ""))
        target_info.setdefault("category_decision", mission_state.get("category_decision", {}))
    if session.get("flag"):
        target_info["flag"] = session["flag"]
    mission_state = session.get("mission_state") or {}
    legacy_pending = False
    if session.get("pending_approval"):
        try:
            legacy_payload = json.loads(session["pending_approval"])
            legacy_pending = str(
                (legacy_payload.get("scan_summary") or {}).get("approval_type", "exploitation")
            ) != "scope"
        except (TypeError, json.JSONDecodeError):
            legacy_pending = True
    approval_status = infer_exploitation_approval_status(
        mission_state,
        pending=bool(session.get("pending_exploitation_approval")) or legacy_pending,
        active=(
            session.get("status") == "active"
            and str(mission_state.get("phase") or session.get("phase") or "")
            not in {"completed", "failed", "cancelled"}
        ),
    )
    # 新 SQLite 投影优先于无显式状态的旧 Mission；启动校正会将推导值
    # 写回索引，详情接口也即时兼容尚未重启服务的旧会话。
    if not mission_state.get("exploitation_approval_status"):
        indexed_status = str(session.get("approval_status") or "")
        if indexed_status and indexed_status != "not_requested":
            approval_status = indexed_status
    mission_state["exploitation_approval_status"] = approval_status
    mission_state.setdefault(
        "exploitation_approval_decision", session.get("approval_decision") or "",
    )
    mission_state.setdefault(
        "exploitation_approval_requested_at", session.get("approval_requested_at") or "",
    )
    mission_state.setdefault(
        "exploitation_approval_resolved_at", session.get("approval_resolved_at") or "",
    )
    session["approval_status"] = approval_status
    target_info["exploitation_approval_status"] = approval_status
    target_info["exploitation_approval_decision"] = mission_state.get(
        "exploitation_approval_decision", "",
    )
    if mission_state.get("flag"):
        target_info["flag"] = mission_state["flag"]
    if "exploitation_approved" in mission_state:
        target_info["exploitation_approved"] = bool(
            mission_state["exploitation_approved"]
        )
    # 会话累计 Token 用量：控制台会话条直接展示，避免前端再发一次请求
    try:
        from core.token_usage import session_usage

        session["token_usage"] = await asyncio.to_thread(
            session_usage, int(current_user["id"]), session_id,
        )
    except Exception:  # noqa: BLE001 — 用量统计失败不影响会话详情
        session["token_usage"] = {
            "session_id": session_id, "calls": 0,
            "input_tokens": 0, "output_tokens": 0, "total_tokens": 0,
        }
    # v0.3.0：Workspace v2 摘要（不暴露宿主绝对路径）
    session["workspace"] = _workspace_summary(
        get_workspace_service(), session["user_id"], session_id,
    )
    return session


@app.get("/api/session/{session_id}/report")
async def download_session_report(
    session_id: str,
    current_user: dict = Depends(get_current_user),
):
    """下载当前用户所属会话的 Summary Agent PDF 报告。

    预生成文件缺失时（历史会话 / 收尾被中断），若 MissionState 携带
    summary 则现场渲染并缓存到 .Reports，避免取消/失败任务永远 404。
    """
    await _verify_session_owner(session_id, current_user["id"])
    report_path = _reports_dir / f"{session_id}.pdf"
    if not report_path.is_file():
        mission_data = None
        session_file = _sessions_dir / f"{session_id}.json"
        if session_file.is_file():
            try:
                mission_data = await asyncio.to_thread(
                    lambda: json.loads(session_file.read_text(encoding="utf-8")),
                )
            except (json.JSONDecodeError, OSError):
                mission_data = None
        summary = str((mission_data or {}).get("summary") or "").strip()
        if not summary:
            raise HTTPException(
                status_code=404,
                detail="该会话未生成报告：任务未完成收尾总结（取消或异常终止）",
            )
        async with _report_render_locks.setdefault(session_id, asyncio.Lock()):
            if not report_path.is_file():  # 双检：并发点击只渲染一次
                try:
                    from Tools.Report import generate_mission_pdf

                    await asyncio.to_thread(
                        generate_mission_pdf,
                        session_id, summary, mission_data, _reports_dir,
                    )
                except Exception as exc:  # noqa: BLE001 - 渲染失败原样上报
                    logger.exception("会话 %s PDF 按需渲染失败", session_id)
                    raise HTTPException(
                        status_code=500,
                        detail=f"报告生成失败：{exc}",
                    ) from exc
    return FileResponse(
        report_path,
        media_type="application/pdf",
        filename=f"lingshu-report-{session_id}.pdf",
    )


@app.get("/api/session/{session_id}/report/markdown")
async def download_session_report_markdown(
    session_id: str,
    current_user: dict = Depends(get_current_user),
):
    """下载当前用户所属会话的 Summary Agent Markdown 报告。"""
    await _verify_session_owner(session_id, current_user["id"])
    markdown = ""
    session_file = _sessions_dir / f"{session_id}.json"
    if session_file.is_file():
        try:
            mission_data = await asyncio.to_thread(
                lambda: json.loads(session_file.read_text(encoding="utf-8")),
            )
            markdown = (mission_data.get("summary") or "").strip()
        except (json.JSONDecodeError, OSError):
            markdown = ""
    if not markdown:
        raise HTTPException(status_code=404, detail="该会话尚未生成 Markdown 报告")
    return Response(
        content=markdown,
        media_type="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="lingshu-report-{session_id}.md"'
        },
    )


@app.get("/api/session/{session_id}/messages")
async def get_session_messages(
    session_id: str,
    after_seq: int = 0,
    before_seq: int | None = None,
    limit: int = 200,
    current_user: dict = Depends(get_current_user),
):
    """获取会话消息历史。"""
    await _verify_session_owner(session_id, current_user["id"])
    page_size = max(20, min(limit, 500))
    messages, snapshots, has_more = await asyncio.to_thread(
        session_store.get_history_page,
        session_id,
        before_seq=before_seq,
        after_seq=max(0, after_seq),
        limit=page_size,
        # 翻阅旧页时未完成快照不会变化，无需重复传输。
        include_snapshots=before_seq is None,
    )
    # 与 SSE 补偿保持同一事件协议；尤其要把 role=user 的记录还原为
    # user_message 气泡，而不是让 React 将其误作 system/message。
    converted = [_message_to_event(message) for message in messages]
    return {
        "messages": converted,
        "snapshots": snapshots,
        "has_more": has_more,
        "oldest_seq": int(messages[0]["seq"]) if messages else None,
        "newest_seq": int(messages[-1]["seq"]) if messages else None,
    }


def _jsonl_export_record(message: dict) -> dict[str, Any]:
    """将数据库行转换为竞赛可提交的单行 JSON，同时保留 raw 原始行。"""
    event_type = message.get("event_type") or (
        "user_message" if message.get("role") == "user" else "message"
    )
    record: dict[str, Any] = {
        "timestamp": message.get("created_at", ""),
        "type": event_type,
        "role": message.get("role", ""),
        "agent": message.get("agent_name", ""),
        "seq": message.get("seq", 0),
    }
    content = message.get("content", "")
    # 结构化事件的 content 是 JSON；展开后便于评审直接阅读，raw 保证原样可追溯。
    if event_type in {
        "tool_call_start", "tool_call_end", "approval_required",
        "approval_resolved", "plan_updated", "nss_submit", "slab_submit", "report_ready",
    }:
        try:
            payload = json.loads(content)
        except (TypeError, json.JSONDecodeError):
            payload = None
        if isinstance(payload, dict):
            if event_type == "tool_call_end":
                record.update({
                    "tool": payload.get("tool_name", ""),
                    "tool_call_id": payload.get("tool_call_id", ""),
                    "arguments": payload.get("full_args", ""),
                    "output": payload.get("output", ""),
                })
            elif event_type == "tool_call_start":
                record.update({
                    "tool": payload.get("tool_name", ""),
                    "tool_call_id": payload.get("tool_call_id", ""),
                })
            else:
                record["payload"] = payload
        else:
            record["content"] = content
    elif event_type in {"text_end", "thinking_end"}:
        try:
            payload = json.loads(content)
        except (TypeError, json.JSONDecodeError):
            payload = None
        if isinstance(payload, dict):
            record["content"] = payload.get("full_text", "")
            record["block_id"] = payload.get("block_id", "")
        else:
            record["content"] = content
    else:
        record["content"] = content
    record["raw"] = {
        "session_id": message.get("session_id", ""),
        "seq": message.get("seq", 0),
        "role": message.get("role", ""),
        "content": content,
        "event_type": message.get("event_type", ""),
        "agent_name": message.get("agent_name", ""),
        "source_id": message.get("source_id", ""),
        "created_at": message.get("created_at", ""),
    }
    return record


@app.get("/api/session/{session_id}/jsonl")
async def download_session_jsonl(
    session_id: str,
    prefix: str = "",
    current_user: dict = Depends(get_current_user),
):
    """导出完整原始会话 JSONL，包含用户、Agent、推理、工具参数及工具输出。"""
    session = await _verify_session_owner(session_id, current_user["id"])
    messages = await asyncio.to_thread(session_store.get_all_messages, session_id)
    snapshots = await asyncio.to_thread(session_store.get_stream_snapshots, session_id)

    import importlib.metadata
    try:
        agentscope_version = importlib.metadata.version("agentscope")
    except importlib.metadata.PackageNotFoundError:
        agentscope_version = "unknown"

    header = {
        "timestamp": session.get("created_at", ""),
        "type": "session_header",
        "session_id": session_id,
        "title": session.get("title", ""),
        "target": session.get("target", ""),
        "goal": session.get("goal", ""),
        "question_numbers": [
            item for item in re.split(r"[,，\s]+", prefix.strip()) if item
        ],
        "tool": "Lingshu / AgentScope",
        "agentscope_version": agentscope_version,
        "note": "完整会话导出；文件名直接使用会话 ID；raw 字段保留数据库原始事件。",
    }

    def lines():
        yield json.dumps(header, ensure_ascii=False) + "\n"
        for message in messages:
            yield json.dumps(_jsonl_export_record(message), ensure_ascii=False) + "\n"
        # 未结束的流仅在任务仍运行时存在；也导出，避免导出时丢失已生成的部分内容。
        for snapshot in snapshots:
            yield json.dumps({
                "timestamp": snapshot.get("updated_at", ""),
                "type": "stream_snapshot",
                "role": "agent",
                "agent": snapshot.get("agent_name", ""),
                "stream_type": snapshot.get("stream_type", ""),
                "block_id": snapshot.get("block_id", ""),
                "content": snapshot.get("content", ""),
            }, ensure_ascii=False) + "\n"

    safe_prefix = "".join(ch for ch in prefix.strip() if ch.isalnum() or ch in "-_")[:40]
    filename = f"{safe_prefix + '-' if safe_prefix else ''}{session_id}.jsonl"
    return StreamingResponse(
        lines(),
        media_type="application/x-ndjson; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/api/session/{session_id}/pending_approval")
async def get_pending_approval(
    session_id: str,
    current_user: dict = Depends(get_current_user),
):
    """检查会话是否有待处理的审批请求。"""
    await _verify_session_owner(session_id, current_user["id"])
    # 新字段按审批类型拆分，pending_approval 保留用于旧会话兼容。
    session = await asyncio.to_thread(session_store.get_session, session_id)
    if not session:
        return {"pending": False}
    pending_raw = (
        session.get("pending_scope_approval")
        or session.get("pending_exploitation_approval")
        or session.get("pending_approval")
    )
    if not pending_raw:
        return {"pending": False}
    if session.get("status") != "active" or session_id not in _active_sessions:
        fields: dict[str, Any] = {
            "pending_approval": None,
            "pending_scope_approval": None,
            "pending_exploitation_approval": None,
        }
        if session.get("approval_status") == "pending":
            fields.update(
                approval_status="cancelled",
                approval_decision="任务结束前审批未完成",
                approval_resolved_at=datetime.now().astimezone().isoformat(),
            )
        if session.get("scope_approval_status") == "pending":
            fields.update(
                scope_approval_status="cancelled",
                scope_approval_decision="任务结束前审批未完成",
                scope_approval_resolved_at=datetime.now().astimezone().isoformat(),
            )
        await ps.submit([
            session_update_operation(session_id, **fields),
        ], wait=True)
        return {"pending": False}
    # 解析并返回完整事件数据
    try:
        payload = json.loads(pending_raw)
        event = {
            "session_id": payload.get("session_id", session_id),
            "scan_summary": payload.get("scan_summary", {}),
            "approval_type": (payload.get("scan_summary") or {}).get("approval_type", "exploitation"),
            "plan_items": payload.get("plan_items", []),
            "reason": payload.get("reason", ""),
            "agent": payload.get("agent", "Orchestrator"),
        }
        return {"pending": True, "event": event}
    except (json.JSONDecodeError, TypeError):
        await ps.submit([
            session_update_operation(
                session_id,
                pending_approval=None,
                pending_scope_approval=None,
                pending_exploitation_approval=None,
                approval_status="cancelled",
                approval_decision="审批请求数据损坏，已安全取消",
                approval_resolved_at=datetime.now().astimezone().isoformat(),
            ),
        ], wait=True)
        return {"pending": False}


@app.delete("/api/session/{session_id}")
async def delete_session(session_id: str, current_user: dict = Depends(get_current_user)):
    """删除会话。

    固定流程（v0.3.0）：校验所有权 → 停止任务和 MCP（关闭 Workspace）→
    将 Workspace 原子移动到内部 trash → 删除消息和状态记录 → 更新 blob
    引用（孤儿 blob 后台物理删除）→ 返回。
    """
    await _verify_session_owner(session_id, current_user["id"])
    # 如果会话仍在运行，先取消并等待
    ctx = _active_sessions.get(session_id)
    if ctx:
        ctx.deleting = True
        deleted_event = {"type": "session_deleted", "session_id": session_id}
        _publish_session_event(ctx, deleted_event)
        # 防止任务取消过程继续向旧浏览器广播审批等迟到事件。
        ctx.subscribers.clear()
        _active_sessions.pop(session_id, None)
    if ctx and ctx.task and not ctx.task.done():
        ctx.task.cancel()
        try:
            await ctx.task
        except (asyncio.CancelledError, Exception):
            pass
    # 终态上下文（含进行中的问答任务）一并清理
    term_ctx = _terminal_contexts.pop(session_id, None)
    if term_ctx is not None:
        term_ctx.deleting = True
        if term_ctx.qa_task is not None and not term_ctx.qa_task.done():
            term_ctx.qa_task.cancel()
            try:
                await term_ctx.qa_task
            except (asyncio.CancelledError, Exception):
                pass
    # 常驻容器：删除会话后绝不能再被复用——它持有即将被搬到 trash 的工作区。
    resident = _resident.pop(session_id)
    if resident is not None:
        try:
            await release_mission_runtime(resident.runner.runtime)
        except Exception:  # noqa: BLE001 - 删除流程不因释放失败中断
            logger.exception("删除会话时释放常驻容器失败: %s", session_id)
    # v0.3.0：关闭并原子移动 Workspace 到 trash（MCP 随 close 释放）
    svc = get_workspace_service()
    trash_path: Path | None = None
    try:
        trash_path = await svc.delete(current_user["id"], session_id)
    except FileNotFoundError:
        pass  # 工作区不存在不阻塞删除
    # 删除 DB 记录（返回孤儿 blob：最后引用被移除的共享 blob）
    await _flush_persistence()
    orphaned_blobs = await asyncio.to_thread(
        session_store.delete_session, session_id,
    )
    # 后台清除孤儿 blob 与 trash（不阻塞响应）
    if orphaned_blobs:
        _spawn_background(
            _purge_orphaned_blobs(svc, orphaned_blobs),
            name=f"lingshu-purge-blobs:{session_id}",
        )
    # 删除 JSON 文件
    session_file = _sessions_dir / f"{session_id}.json"
    if session_file.is_file():
        await asyncio.to_thread(session_file.unlink)
    report_file = _reports_dir / f"{session_id}.pdf"
    if report_file.is_file():
        if trash_path is None:
            trash_path = svc.root / "trash" / f"{session_id}-{int(time.time())}"
            trash_path.mkdir(parents=True, exist_ok=True)
        report_trash = trash_path / "reports"
        report_trash.mkdir(parents=True, exist_ok=True)
        await asyncio.to_thread(os.replace, report_file, report_trash / report_file.name)
    publish_account_event(
        current_user["id"], "account_session_deleted", session_id=session_id,
    )
    return {"status": "deleted"}


async def _purge_orphaned_blobs(
    svc: Any,
    orphaned_blobs: list[str],
) -> None:
    """后台物理删除不再被引用的共享 blob（删除失败静默保留，可重试）。"""
    for sha256 in orphaned_blobs:
        try:
            svc.remove_blob_if_unreferenced(sha256, referenced=False)
        except Exception:  # noqa: BLE001
            pass


@app.get("/api/session/{session_id}/artifacts")
async def get_session_artifacts(
    session_id: str,
    current_user: dict = Depends(get_current_user),
):
    """列出会话的可下载产物（相对路径 + 大小 + 修改时间）。"""
    await _verify_session_owner(session_id, current_user["id"])
    return {
        "session_id": session_id,
        "artifacts": _list_workspace_artifacts(
            get_workspace_service(), current_user["id"], session_id,
        ),
    }


@app.get("/api/session/{session_id}/artifacts/text")
async def get_session_artifact_text(
    session_id: str,
    path: str,
    max_bytes: int = 200_000,
    current_user: dict = Depends(get_current_user),
):
    """在线读取文本产物（工具 stdout/stderr、日志、JSON 等）。

    只返回前 ``max_bytes``（硬上限 200KB），前端用 ``truncated`` 提示下载
    完整文件；含 NUL 的二进制返回 415，由前端回退为下载。
    """
    await _verify_session_owner(session_id, current_user["id"])
    try:
        payload = await asyncio.to_thread(
            _read_artifact_text,
            get_workspace_service(), current_user["id"], session_id, path,
            max_bytes=max_bytes,
        )
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="产物不存在") from None
    except (PermissionError, ValueError):
        raise HTTPException(status_code=403, detail="路径超出工作区范围") from None
    if payload.get("binary"):
        raise HTTPException(status_code=415, detail="该产物为二进制文件，请下载查看")
    return payload


@app.get("/api/session/{session_id}/artifacts/file")
async def get_session_artifact_file(
    session_id: str,
    path: str,
    current_user: dict = Depends(get_current_user),
):
    """下载会话产物（仅限工作区内相对路径，拒绝逃逸）。"""
    await _verify_session_owner(session_id, current_user["id"])
    try:
        target = _resolve_artifact_path(
            get_workspace_service(), current_user["id"], session_id, path,
        )
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="产物不存在") from None
    except (PermissionError, ValueError):
        raise HTTPException(status_code=403, detail="路径超出工作区范围") from None
    return FileResponse(target, filename=Path(path).name)


@app.post("/api/session/{session_id}/resume")
async def resume_session(
    session_id: str,
    current_user: dict = Depends(get_current_user),
):
    """继续任务：校验所有权与可恢复状态后，把会话重新投入运行。

    v0.3.0 语义：
    - 终态（completed/failed/cancelled）不重复执行，返回已终态；
    - uncertain 存在不确定动作，要求用户明确确认（resume_status 置
      resumable 后调用方走正常恢复路径）；
    - 其余状态（fresh/running/resumable）重新创建后台任务。
    具体恢复执行由 run_mission 的 resume 分支完成；此处负责闸门与状态登记。
    """
    session = await _verify_session_owner(session_id, current_user["id"])
    if session_id in _active_sessions:
        raise HTTPException(status_code=409, detail="会话正在运行中")
    summary = _workspace_summary(
        get_workspace_service(), current_user["id"], session_id,
    )
    status = (summary or {}).get("resume_status", "fresh")
    if status == "uncertain":
        raise HTTPException(
            status_code=409,
            detail="会话存在未确认的不确定动作，请先确认或放弃后重试",
        )
    terminal_phases = {"completed", "failed", "cancelled"}
    if session.get("phase") in terminal_phases or status == "terminal":
        return {
            "session_id": session_id,
            "status": "terminal",
            "phase": session.get("phase"),
        }
    # 登记恢复状态并重新启动任务
    await ps.submit([
        # interrupted 会话重新跑起来时必须回到 active，否则运行中的会话在列表里
        # 仍显示"已中断"。phase 保持原值交给 run_mission 的 resume 分支续跑。
        session_update_operation(session_id, resume_status="running", status="active"),
    ], wait=True)
    goal = session.get("goal") or ""
    provider = session.get("provider") or "deepseek"
    model = session.get("model") or "Min"
    target = session.get("target") or ""
    # 新建任务可能把网络授权目标与上传附件分开保存；恢复时必须重新
    # 使用附件作为执行目标，否则只会拿 IP 去做本地附件分析。
    target_info: dict[str, Any] = {}
    raw_target_info = session.get("target_info")
    if raw_target_info:
        try:
            parsed_target_info = json.loads(raw_target_info) if isinstance(raw_target_info, str) else raw_target_info
            if isinstance(parsed_target_info, dict):
                target_info = parsed_target_info
        except (TypeError, ValueError, json.JSONDecodeError):
            target_info = {}
    authorized_target = str(target_info.get("authorized_target") or target or "")
    attachment_target = str(target_info.get("attachment_target") or "").strip() or None
    execution_target = _normalize_uploaded_target(attachment_target) if attachment_target else target
    ctx = SessionContext(
        session_id=session_id,
        user_id=current_user["id"],
        input_queue=asyncio.Queue(maxsize=128),
    )
    _active_sessions[session_id] = ctx
    callback = _make_session_callback(session_id, ctx)
    callback("mission_resume", target=authorized_target, goal=goal,
             attachment_target=attachment_target or "")
    task = asyncio.create_task(
        _run_and_cleanup(session_id, ctx, execution_target, goal, model, provider, callback,
                         resume=True,
                         thinking_intensity=str(session.get("thinking_intensity") or "medium"),
                         authorized_target=(authorized_target if attachment_target else None),
                         run_mode=str(target_info.get("run_mode") or "standard").strip().lower() or "standard",
                         mission_mode=str(target_info.get("mission_mode") or "").strip(),
                         auto_scope_expand=bool(target_info.get("auto_scope_expand", False)),
                         # 处置/提权授权沿用创建时的值（续跑不可补授权）
                         containment_approved=target_info.get("containment_approved"),
                         root_privilege_approved=bool(target_info.get("root_privilege_approved", False)),
                         fast_summary=bool(target_info.get("fast_summary", True)),
                         token_soft_budget=int(target_info.get("token_soft_budget") or 0)),
    )
    ctx.task = task
    return {"session_id": session_id, "status": "resumed"}


@app.post("/api/session/{session_id}/containment-consent")
async def grant_containment_consent(
    session_id: str,
    grant: bool = True,
    current_user: dict = Depends(get_current_user),
):
    """（已废弃）处置授权改为创建任务时确认。

    应急响应任务默认在创建时授权处置（`containment_approved`），运行中不可
    补授权——处置会改目标状态，授权必须与任务范围同时确认。此端点保留仅为
    兼容旧前端/脚本：一律返回 409 并说明如何重新授权。
    """
    await _verify_session_owner(session_id, current_user["id"])
    raise HTTPException(
        status_code=409,
        detail=(
            "处置授权只在创建/重跑任务时确认（应急响应默认开启），运行中不可补授权。"
            "请重跑任务并勾选「授权处置」。"
        ),
    )


@app.get("/api/session/{session_id}/c2")
async def get_session_c2(
    session_id: str,
    current_user: dict = Depends(get_current_user),
):
    """C2 控制台数据：授权状态、动作历史与 msfrpcd 实时状态。"""
    from Tools import C2 as c2_channel

    await _verify_session_owner(session_id, current_user["id"])
    session_file = _sessions_dir / f"{session_id}.json"
    if not session_file.is_file():
        raise HTTPException(status_code=404, detail="任务状态文件不存在")

    def _load() -> dict[str, Any]:
        try:
            return json.loads(session_file.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return {}

    mission = await asyncio.to_thread(_load)
    approved = bool(mission.get("c2_approved"))
    status = await c2_channel.status()
    if not approved:
        # 未授权时只回可用性，不暴露 msfrpcd 的作业/会话明细。
        status = {**status, "jobs": [], "sessions": []}

    # 已实施 C2：只认 mission.c2_actions 里实际执行过的动作（listener/exec/
    # kill_session），用 msfrpcd 实时状态标注 active/stopped；线索一概不列。
    # 范围标注只帮操作员先看清，动作层仍会再校验一次。
    from Tools.ScopeRegistry import ScopeRegistry

    registry = ScopeRegistry()
    if mission.get("authorized_scope"):
        registry.restore(mission.get("authorized_scope") or {})
    base_host = str((mission.get("target_spec") or {}).get("host") or "")
    if base_host:
        registry.add_base_target(base_host)
    implemented = await asyncio.to_thread(
        c2_channel.implemented_targets, mission, status,
    )
    for item in implemented:
        host = str(item.get("host") or "")
        item["in_scope"] = bool(host) and registry.is_target_allowed(host)

    # run_mode 存在 target_info（DB 投影），Mission JSON 里没有。
    session_row = await asyncio.to_thread(session_store.get_session, session_id) or {}
    target_info: dict[str, Any] = {}
    raw_info = session_row.get("target_info")
    if raw_info:
        try:
            parsed = json.loads(raw_info) if isinstance(raw_info, str) else raw_info
            if isinstance(parsed, dict):
                target_info = parsed
        except (TypeError, ValueError, json.JSONDecodeError):
            target_info = {}

    return {
        "session_id": session_id,
        "approved": approved,
        "approval_decision": mission.get("c2_approval_decision") or "",
        "approval_resolved_at": mission.get("c2_approval_resolved_at") or "",
        "actions": mission.get("c2_actions") or [],
        "implemented": implemented,
        "run_mode": str(target_info.get("run_mode") or "standard"),
        "status": status,
    }


class C2SettingsPayload(BaseModel):
    url: str | None = None
    username: str | None = None
    password: str | None = None   # None=保持不变；""=清除
    enabled: bool | None = None


@app.get("/api/settings/c2")
async def get_c2_settings(current_user: dict = Depends(get_current_user)):
    """msfrpcd 平台配置（脱敏；仅超级管理员）。"""
    _require_superadmin(current_user)
    from core import c2_config

    return await asyncio.to_thread(c2_config.c2_settings_brief)


@app.put("/api/settings/c2")
async def update_c2_settings(
    data: C2SettingsPayload,
    current_user: dict = Depends(get_current_user),
):
    """写入 msfrpcd 平台配置（密码 Fernet 加密落盘；仅超级管理员）。"""
    _require_superadmin(current_user)
    from core import c2_config

    try:
        return await asyncio.to_thread(
            c2_config.set_c2_settings,
            url=data.url,
            username=data.username,
            password=data.password,
            enabled=data.enabled,
        )
    except c2_config.C2ConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/settings/c2/test")
async def test_c2_settings(current_user: dict = Depends(get_current_user)):
    """测试当前配置能否连上 msfrpcd（只回摘要，不暴露会话细节）。"""
    _require_superadmin(current_user)
    from Tools import C2 as c2_channel

    status = await c2_channel.status()
    return {
        "available": bool(status.get("available")),
        "version": status.get("version") or "",
        "error": status.get("error") or "",
        "jobs": len(status.get("jobs") or []),
        "sessions": len(status.get("sessions") or []),
    }


@app.get("/api/session/{session_id}/intel")
async def get_session_intel(session_id: str, current_user: dict = Depends(get_current_user)):
    """会话情报视图数据：资产台账 / 攻击链 / 假设 / 发现 / IOC / 等保判定。"""
    await _verify_session_owner(session_id, current_user["id"])
    session_file = _sessions_dir / f"{session_id}.json"
    if not session_file.is_file():
        return {"session_id": session_id, "assets": [], "endpoints": [],
                "observers": [],
                "attempts": [], "containment_approved": False,
                "containment_actions": [],
                "c2_approved": False, "c2_actions": [],
                "attack_chain": [], "hypotheses": [], "findings": [],
                "iocs": [], "verdicts": []}

    def _load():
        try:
            return json.loads(session_file.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return {}

    mission = await asyncio.to_thread(_load)
    facts = mission.get("facts") or []
    # findings 只在落盘时保存 evidence_id；这里按 Evidence 关联验证状态，
    # 让 UI/报告能区分“已验证漏洞”和“候选发现”，不改历史 JSON。
    evidence_status = {
        str(item.get("id")): ((item.get("verification") or {}).get("status") or "")
        for item in (mission.get("evidence_records") or [])
        if isinstance(item, dict)
    }
    findings = []
    for item in mission.get("findings") or []:
        if not isinstance(item, dict):
            continue
        entry = dict(item)
        entry["verification_status"] = evidence_status.get(
            str(entry.get("evidence_id") or ""), "",
        )
        findings.append(entry)
    return {
        "session_id": session_id,
        "target": mission.get("target") or "",
        "goal": mission.get("goal") or "",
        "mission_mode": mission.get("mission_mode") or "",
        "phase": mission.get("phase") or "",
        "success": mission.get("success"),
        "flag": mission.get("flag"),
        "assets": mission.get("assets") or [],
        # 端点层：资产之下的具体路径/方法/状态码——测绘视图与发现回连都靠它
        "endpoints": mission.get("endpoints") or [],
        # 观测对象（攻击者基础设施）：只登记不出网，供处置引用与测绘视图展示
        "observers": mission.get("observers") or [],
        # 行动时间线：每次专家派遣的起止时间与信息增益（AttemptRecord）
        "attempts": mission.get("attempts") or [],
        # 处置通道：操作员授权状态与已执行的处置动作（蓝队）
        "containment_approved": bool(mission.get("containment_approved")),
        # root 提权授权（IR）：非 root 登录账号处置 www-data 属主文件时必需
        "root_privilege_approved": bool(mission.get("root_privilege_approved")),
        "containment_actions": mission.get("containment_actions") or [],
        # C2（红队）：操作员授权状态与动作历史；实时作业/会话走 /c2
        "c2_approved": bool(mission.get("c2_approved")),
        "c2_actions": mission.get("c2_actions") or [],
        "attack_chain": mission.get("attack_chain") or [],
        "hypotheses": mission.get("hypotheses") or [],
        "findings": findings,
        "iocs": [f for f in facts if str(f.get("category") or "") == "ioc"],
        "verdicts": [f for f in facts if str(f.get("category") or "") == "verdict"],
        "evidence_records": mission.get("evidence_records") or [],
    }


@app.get("/api/dashboard")
async def get_dashboard(current_user: dict = Depends(get_current_user)):
    """仪表板聚合：任务分布/成功率/资产规模/Token 用量/近期任务。"""
    def _query():
        from core.auth import get_db

        conn = get_db()
        conn.row_factory = sqlite3.Row
        total = conn.execute("SELECT COUNT(*) c FROM sessions").fetchone()["c"]
        by_status = {
            row["status"]: row["c"]
            for row in conn.execute(
                "SELECT status, COUNT(*) c FROM sessions GROUP BY status")
        }
        # idle 是"任务已终态、容器还热着"的运行态。成功率与"完成"口径不能
        # 因为它把刚跑完的任务算丢，按 success/phase 把 idle 归回原终态。
        idle_outcomes = {
            row["outcome"]: row["c"]
            for row in conn.execute(
                """SELECT CASE WHEN phase = 'cancelled' THEN 'cancelled'
                               WHEN success = 1 THEN 'completed'
                               ELSE 'failed' END outcome, COUNT(*) c
                   FROM sessions WHERE status = 'idle' GROUP BY outcome""")
        }
        by_mode = {
            row["m"]: row["c"]
            for row in conn.execute(
                """SELECT COALESCE(json_extract(target_info, '$.run_mode'),
                                   'standard') m, COUNT(*) c
                   FROM sessions GROUP BY m""")
        }
        by_mission = {
            row["m"]: row["c"]
            for row in conn.execute(
                """SELECT COALESCE(json_extract(target_info, '$.mission_mode'),
                                   'auto') m, COUNT(*) c
                   FROM sessions GROUP BY m ORDER BY c DESC""")
        }
        recent = [
            dict(row) for row in conn.execute(
                """SELECT id, title, target, status, phase, success, created_at,
                          COALESCE(json_extract(target_info, '$.run_mode'),
                                   'standard') run_mode
                   FROM sessions ORDER BY created_at DESC LIMIT 12""")
        ]
        assets_total = 0
        mlps_verdicts = 0
        sessions_dir = _sessions_dir
        if sessions_dir.is_dir():
            for path in sorted(sessions_dir.glob("*.json"),
                               key=lambda p: p.stat().st_mtime, reverse=True)[:60]:
                try:
                    mission = json.loads(path.read_text(encoding="utf-8"))
                except Exception:  # noqa: BLE001
                    continue
                assets_total += len(mission.get("assets") or [])
                mlps_verdicts += sum(
                    1 for f in mission.get("facts") or []
                    if str(f.get("category") or "") == "verdict")
        return {
            "total": total, "by_status": by_status, "by_mode": by_mode,
            "by_mission": by_mission, "recent": recent,
            "idle_outcomes": idle_outcomes,
            "assets_total": assets_total, "mlps_verdicts": mlps_verdicts,
        }

    stats = await asyncio.to_thread(_query)
    completed = (
        stats["by_status"].get("completed", 0)
        + stats["idle_outcomes"].get("completed", 0)
    )
    failed = (
        stats["by_status"].get("failed", 0)
        + stats["idle_outcomes"].get("failed", 0)
    )
    finished = completed + failed
    try:
        from core.token_usage import platform_usage_summary

        usage = platform_usage_summary(days=30)
    except Exception:  # noqa: BLE001 — 用量统计失败不阻断仪表板
        usage = {}
    return {
        **stats,
        "settled_completed": completed,
        "success_rate": round(completed / finished * 100, 1) if finished else None,
        # platform_usage_summary 返回 calls/input_tokens/output_tokens（_total_row），
        # 这里汇总成前端要的总数；统计失败（usage={}）时保持 null 让前端显示 —
        "token_usage": {
            "total_tokens": (
                usage.get("input_tokens", 0) + usage.get("output_tokens", 0)
            ) if usage else None,
            "calls": usage.get("calls") if usage else None,
        },
    }


@app.post("/api/session/{session_id}/cancel")
async def cancel_session(session_id: str, current_user: dict = Depends(get_current_user)):
    """取消会话并等待 Agent、工具任务与 shell 进程组完成清理。"""
    await _verify_session_owner(session_id, current_user["id"])
    stored_session = await asyncio.to_thread(session_store.get_session, session_id)
    if stored_session and stored_session.get("phase") in {"completed", "failed", "cancelled"}:
        return {
            "session_id": session_id,
            "status": stored_session.get("phase"),
            "message": "任务已经结束，不能再取消；总结报告可继续生成。",
        }
    ctx = _active_sessions.get(session_id)
    if ctx is None or ctx.task is None or ctx.task.done():
        raise HTTPException(status_code=404, detail="会话不存在或已结束")

    # 0) 记录停止意图：AgentScope 可能吞掉 CancelledError，
    #    _run_and_cleanup 据此将终态强制收敛为 cancelled。
    ctx.cancel_requested = True

    # 将停止意图写入与 Orchestrator 共享的状态。这个标记优先级高于
    # steering，防止 CancelledError 被误判成“中途指令”后恢复运行。
    ctx.steering_state["cancel_requested"] = True
    ctx.steering_state["pending"] = None
    ctx.steering_state["processed"] = False
    ctx.steering_state["queue"] = []

    # 1) 按 AgentScope 官方机制，直接取消承载 reply_stream 的 task。
    for agent_task in tuple(ctx.agent_tasks):
        if not agent_task.done():
            agent_task.cancel()

    # 2) 同时取消外层任务，打断阶段调度和非 Agent 等待。
    ctx.task.cancel()

    # 3) 先落库为已取消；保留 ctx 直到 finally 完成，这样 SSE 能收到终态。
    await ps.submit([
        session_update_operation(
            session_id, status="cancelled", phase="cancelled", pending_approval=None,
        ),
    ], wait=True)
    # 4) 等待 run_mission finally 完成 Agent task、逆向服务和 shell 进程组清理。
    # 接口成功返回即表示本会话后台执行已经真正结束。
    try:
        await asyncio.wait_for(asyncio.shield(ctx.task), timeout=20)
    except asyncio.CancelledError:
        pass
    except asyncio.TimeoutError as exc:
        # 再次发送取消，且不谎报“已停止”。ctx 保留以便 finally 后续清理。
        ctx.task.cancel()
        raise HTTPException(
            status_code=504,
            detail="任务停止超时，后台清理仍在进行，请稍后重试",
        ) from exc
    finally:
        if ctx.task is None or ctx.task.done():
            _active_sessions.pop(session_id, None)
    return {"status": "cancelled", "message": "任务及其后台 Agent/命令进程已全部停止"}


# ══════════════════════════════════════════════════
#  旧端点兼容（deprecated）
# ══════════════════════════════════════════════════

@app.post("/api/mission/start")
async def start_mission_compat(req: MissionStartRequest, current_user: dict = Depends(get_current_user)):
    """[deprecated] 旧版启动端点，代理到 session/start + 返回 SSE 流。"""
    result = await session_start(req, current_user)
    session_id = result["session_id"]
    ctx = _active_sessions.get(session_id)
    if ctx:
        return StreamingResponse(
            _session_event_generator(session_id, ctx),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
        )
    return result


@app.get("/api/mission/stream")
async def stream_events_compat(current_user: dict = Depends(get_current_user)):
    """[deprecated] 旧版全局事件流，建议使用 /api/session/{id}/stream。"""
    # 如果有活跃会话，代理到第一个活跃会话的流
    for sid, ctx in _active_sessions.items():
        if ctx.user_id == current_user["id"]:
            return StreamingResponse(
                _session_event_generator(sid, ctx),
                media_type="text/event-stream",
                headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
            )
    # 无活跃会话时返回旧全局流
    return StreamingResponse(
        _event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
    )


@app.post("/api/mission/cancel")
async def cancel_mission_compat(current_user: dict = Depends(get_current_user)):
    """[deprecated] 旧版取消端点，代理到最近活跃会话。"""
    # 查找当前用户最近的活跃会话
    for sid, ctx in _active_sessions.items():
        if ctx.user_id == current_user["id"] and ctx.task and not ctx.task.done():
            ctx.task.cancel()
            return {"status": "cancelled", "session_id": sid}
    return {"status": "no_task", "message": "没有正在运行的任务可以取消"}


@app.get("/api/mission/state")
async def mission_state_compat(current_user: dict = Depends(get_current_user)):
    """[deprecated] 旧版状态端点，代理到最近会话的 state。"""
    # 优先查找当前用户的活跃会话
    for sid, ctx in _active_sessions.items():
        if ctx.user_id == current_user["id"]:
            session_file = _sessions_dir / f"{sid}.json"
            if session_file.is_file():
                try:
                    return await asyncio.to_thread(
                        lambda: json.loads(session_file.read_text(encoding="utf-8")),
                    )
                except (json.JSONDecodeError, OSError):
                    pass
    # 兜底读取旧路径
    if _mission_store_path.is_file():
        try:
            return await asyncio.to_thread(
                lambda: json.loads(_mission_store_path.read_text(encoding="utf-8")),
            )
        except (json.JSONDecodeError, OSError):
            pass
    return {"phase": "idle", "message": "无运行中的任务"}


@app.get("/api/mission/history")
async def mission_history(limit: int = 20, current_user: dict = Depends(get_current_user)):
    """读取长期记忆中的任务历史。"""
    if _long_memory_path.is_file():
        try:
            data = await asyncio.to_thread(
                lambda: json.loads(_long_memory_path.read_text(encoding="utf-8")),
            )
            missions = data.get("missions", [])
            return {"missions": missions[-limit:], "total": len(missions)}
        except (json.JSONDecodeError, OSError):
            pass
    return {"missions": [], "total": 0}


@app.post("/api/mission/upload")
async def upload_target(
    request: Request,
    files: list[UploadFile] = File(...),
    current_user: dict = Depends(get_current_user),
):
    """批量上传目标文件；多文件返回独立批次目录作为任务目标。"""
    max_file_size = max(
        1, int(os.getenv("LINGSHU_UPLOAD_MAX_FILE_BYTES", str(100 * 1024 * 1024))),
    )
    max_total_size = max(
        max_file_size,
        int(os.getenv("LINGSHU_UPLOAD_MAX_BATCH_BYTES", str(300 * 1024 * 1024))),
    )
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            # 允许有界 multipart 元数据开销，但在表单解析前由中间件/代理
            # 配置同一上限可获得完整的早期拒绝能力。
            if int(content_length) > max_total_size + 2 * 1024 * 1024:
                raise HTTPException(status_code=413, detail="上传请求体超过配置上限")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Content-Length 无效") from exc
    if not files:
        raise HTTPException(status_code=400, detail="至少选择一个文件")
    if len(files) > 20:
        raise HTTPException(status_code=413, detail="单次最多上传 20 个文件")

    workspace = get_workspace_service()
    try:
        await asyncio.to_thread(workspace.ensure_capacity)
    except WorkspaceCapacityError as exc:
        raise HTTPException(status_code=507, detail=str(exc)) from exc
    user_dir = _upload_dir / str(current_user["id"])
    user_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    batch_id = uuid.uuid4().hex
    staging_dir = user_dir / f".{batch_id}.uploading"
    batch_dir = user_dir / batch_id
    staging_dir.mkdir(parents=True, exist_ok=False, mode=0o700)
    uploaded: list[dict[str, Any]] = []
    total_size = 0
    try:
        for index, upload in enumerate(files, 1):
            raw_name = (upload.filename or f"upload-{index}").replace("\\", "/")
            safe_name = Path(raw_name).name.strip()
            safe_name = "".join(
                char for char in safe_name
                if ord(char) >= 32 and char not in {'\u202a', '\u202b', '\u202d', '\u202e', '\u2066', '\u2067', '\u2068', '\u2069'}
            )
            encoded = safe_name.encode("utf-8")[:180]
            safe_name = encoded.decode("utf-8", errors="ignore").rstrip(" .")
            if safe_name in {"", ".", ".."}:
                safe_name = f"upload-{index}"
            stored_name = f"{index:02d}-{uuid.uuid4().hex[:8]}-{safe_name}"
            destination = staging_dir / stored_name
            part_path = staging_dir / f".{stored_name}.part"
            file_size = 0
            reserved_bytes = 0
            with part_path.open("xb") as handle:
                while chunk := await upload.read(1024 * 1024):
                    file_size += len(chunk)
                    total_size += len(chunk)
                    if file_size > max_file_size:
                        raise HTTPException(
                            status_code=413,
                            detail=f"文件 {safe_name} 超过配置上限 {max_file_size} 字节",
                        )
                    if total_size > max_total_size:
                        raise HTTPException(status_code=413, detail="文件总大小超过配置上限")
                    if len(chunk) > reserved_bytes:
                        reserve = max(16 * 1024 * 1024, len(chunk))
                        try:
                            await asyncio.to_thread(
                                workspace.ensure_capacity, reserve,
                            )
                        except WorkspaceCapacityError as exc:
                            raise HTTPException(status_code=507, detail=str(exc)) from exc
                        reserved_bytes += reserve
                    await asyncio.to_thread(handle.write, chunk)
                    reserved_bytes -= len(chunk)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(part_path, destination)
            uploaded.append({"filename": safe_name, "stored_name": stored_name, "size": file_size})
        os.replace(staging_dir, batch_dir)
        for item in uploaded:
            item["path"] = str(batch_dir / item["stored_name"])
    except BaseException:
        shutil.rmtree(staging_dir, ignore_errors=True)
        shutil.rmtree(batch_dir, ignore_errors=True)
        raise
    finally:
        for upload in files:
            await upload.close()

    target_path = uploaded[0]["path"] if len(uploaded) == 1 else str(batch_dir)
    return {
        "files": uploaded,
        "count": len(uploaded),
        "total_size": total_size,
        "target": target_path,
        "path": target_path,
        "message": f"已上传 {len(uploaded)} 个文件",
    }


# Vite fingerprints every production asset.  Serve only files beneath the
# expected dist directory, then let client-side React Router handle routes.
@app.get("/assets/{asset_path:path}")
async def vite_asset(asset_path: str):
    root = (_PROJECT_ROOT / "webui" / "dist" / "assets").resolve()
    candidate = (root / asset_path).resolve()
    if root not in candidate.parents or not candidate.is_file():
        raise HTTPException(status_code=404, detail="静态资源未找到")
    return FileResponse(candidate, headers={"Cache-Control": "public, max-age=31536000, immutable"})


@app.get("/{frontend_path:path}", response_class=HTMLResponse)
async def react_spa(frontend_path: str):
    """SPA fallback, deliberately declared after all API routes."""
    del frontend_path
    html_path = _PROJECT_ROOT / "webui" / "dist" / "index.html"
    if html_path.is_file():
        return HTMLResponse(html_path.read_text(encoding="utf-8"), headers={"Cache-Control": "no-store"})
    raise HTTPException(status_code=404, detail="React 前端尚未构建")


if __name__ == "__main__":
    import uvicorn
    # SSE 是长连接：浏览器开着的会话流不会自己断，uvicorn 默认无限等
    # "connections to close"，停服会一直挂着（2026-11-28 实测卡死 >90s，
    # 只能 SIGKILL）。给优雅关闭设上限，超时后直接结束进程。
    uvicorn.run(
        "api:app", host="0.0.0.0", port=8080, reload=False, log_level="info",
        timeout_graceful_shutdown=5,
    )

