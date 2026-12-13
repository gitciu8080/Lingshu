#!/usr/bin/env python3
"""NSSCTF Agent Arena 工作台脚本（Web API 版）。

不再直接调用 main.run_mission，而是通过灵枢 Web 后端（api.py 的
FastAPI + SSE）创建会话并消费事件流，从而在前端控制台实时看到
完整的攻击流程（Brain → Orchestrator → Recon → Attack → 提交）。

流程：
  1. NSSCTF API：current → next 领取/复用一道题
  2. 有容器用容器地址作目标，有附件则下载附件，皆无则把题面写成文本
  3. 调用灵枢 Web API：登录 → /api/session/start 创建会话
  4. 订阅 /api/session/{id}/stream 的 SSE，实时打印阶段/Agent/工具事件；
     收到 approval_required 时自动向 /api/session/{id}/message 发送"批准"
  5. 等 mission_end 后从会话详情取 flag，严格校验格式后提交到 NSSCTF；
     会话超时/断流未到终态时立即 cancel 后台会话（防止越时后 Orchestrator
     迟到自动提交错误候选、以及遗留僵尸会话）；只有任务终态确认过的
     flag 才由工作台提交；按 --retries 配置完成分析并复核平台状态后，
     才允许放弃

依赖 Web 后端已启动：
    python api.py          # 默认 0.0.0.0:8080

用法示例:
    python workbench_nss.py
    python workbench_nss.py --rounds 3
    python workbench_nss.py --loop --api-url http://localhost:8080
    # 默认使用 DeepSeek（推理强度 Min），可显式覆盖
    python workbench_nss.py --provider zhipu   # 切换 zhipu/GLM（默认 Max）
    python workbench_nss.py --provider deepseek --model Min
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

import httpx

from core.http_client import lingshu_async_client

# ── NSSCTF Agent Arena API ──
NSS_API_BASE = "https://www.nssctf.cn/api"

# 默认 Agent Token：优先读环境变量 NSSCTF_AGENT_TOKEN，否则使用此默认值
#DEFAULT_TOKEN = "nss_agent_tGo34OLhnTcIkScqkF7-JimArC0nhqjGe1Ql1Zd3hYQ"
DEFAULT_TOKEN = "nss_agent_DDgiJq810KDAhFx_TanoQcpZH_M9lqHThk_9OHiqsUg"
#DEFAULT_TOKEN = "nss_agent_3n-RbnCNc8r8JgFONn4-1OcCntgoDHXoiV1syInHRR4"


# ── 灵枢 Web 后端 ──
DEFAULT_API_URL = os.environ.get("LINGSHU_API_URL", "http://localhost:8080")
# 默认 Web 登录账号（auth.py 中创建的用户）
DEFAULT_USERNAME = os.environ.get("LINGSHU_USER", "admin")
DEFAULT_PASSWORD = os.environ.get("LINGSHU_PASS", "gdcp@2026")
# NSS Workbench 默认使用 DeepSeek。可由 CLI 或环境变量覆盖；未显式指定
# --model 时，zhipu 使用 Max，其它 Provider（含 deepseek）使用 Min。
DEFAULT_PROVIDER = (
    os.environ.get("NSS_LLM_PROVIDER", "deepseek").strip().lower() or "deepseek"
)
DEFAULT_MODEL = os.environ.get("NSS_MODEL_LEVEL", "").strip()

# 附件 / 题面工作目录
ARENA_WORKDIR = Path(__file__).resolve().parent / "WorkDir" / "arena"
ARENA_WORKDIR.mkdir(parents=True, exist_ok=True)

# 解题相对 TTL 的提前量（秒），避免超时结算前还在跑
TTL_MARGIN = 120

# 平台按题目原生格式校验 flag（不限定 NSSCTF 前缀）：Arena 承载 LitCTF/
# DASCTF 等归档题，原生格式可能是 flag{...}、LitCTF{...} 等。提取时按
# 通用 `前缀{内容}` 匹配，保留原生前缀（2026-11-15 通宵压测复盘：严格
# NSSCTF{} 假设导致 attempt#13561 正确内容被换壳 6 连错）。
NSS_FLAG_PATTERN = re.compile(r"\b[A-Za-z][A-Za-z0-9_-]{0,31}\{[^{}\r\n]{1,4096}\}")


def _resolve_model_level(provider: str, requested: str | None) -> str:
    """解析 -m 参数：思考级别（Low/Min/Max）或具体模型名。

    级别由后端映射为该配置对应档位的具体模型与思考强度（Min=首个、
    Max=第二、Low=第三）；具体模型名原样透传，配合 --thinking 指定强度。
    未指定时 Zhipu/GLM 默认 Max，其它 Provider 默认 Min。
    """
    if requested:
        # Low/Min/Max（后端映射档位模型与强度）或具体模型名，均原样透传
        return requested
    return "Max" if provider.strip().lower() == "zhipu" else "Min"


def _is_model_level(value: str | None) -> bool:
    return str(value or "").strip() in {"Low", "Min", "Max"}


def _mask_token(token: str) -> str:
    """脱敏展示 Token，避免日志泄露完整令牌。"""
    if len(token) <= 12:
        return token[:3] + "****" + token[-3:]
    return token[:6] + "****" + token[-4:]


def _extract_nss_flag(value: Any) -> str | None:
    """从 Agent 输出中提取平台接受的原生格式 flag（`前缀{...}`，不限 NSSCTF）。"""
    if not isinstance(value, str):
        return None
    match = NSS_FLAG_PATTERN.search(value.strip())
    return match.group(0) if match else None


# ── NSSCTF API 客户端 ──

async def _nss_request(
    client: httpx.AsyncClient,
    method: str,
    path: str,
    token: str,
    payload: dict | None = None,
) -> dict[str, Any]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    resp = await client.request(method, f"{NSS_API_BASE}{path}", headers=headers, json=payload)
    resp.raise_for_status()
    body = resp.json()
    if body.get("code") not in (200, None):
        raise RuntimeError(f"NSS API 错误 {body.get('code')}: {body.get('message', body)}")
    return body.get("data", {})


async def _download_annex(
    client: httpx.AsyncClient,
    token: str,
    attempt_id: int,
    annex: dict,
) -> Path:
    annex_url = annex.get("url")
    if not annex_url:
        raise ValueError("附件缺少 url")
    raw_name = annex.get("name") or f"annex_{attempt_id}"
    safe_name = Path(raw_name).name or f"annex_{attempt_id}"
    workdir = ARENA_WORKDIR / f"attempt_{attempt_id}"
    workdir.mkdir(parents=True, exist_ok=True)
    dest = workdir / safe_name

    headers = {"Authorization": f"Bearer {token}"}
    async with client.stream("GET", annex_url, headers=headers) as resp:
        if resp.status_code in (401, 403):
            async with client.stream("GET", annex_url) as resp2:
                resp2.raise_for_status()
                with dest.open("wb") as f:
                    async for chunk in resp2.aiter_bytes():
                        f.write(chunk)
        else:
            resp.raise_for_status()
            with dest.open("wb") as f:
                async for chunk in resp.aiter_bytes():
                    f.write(chunk)
    return dest


async def _poll_container_url(
    client: httpx.AsyncClient,
    token: str,
    attempt_id: int,
    wait_seconds: int = 120,
) -> str | None:
    """等待容器就绪并返回可访问 URL。

    有些题目容器是延迟创建的，领取时 url 可能为空，需要轮询
    attempt 详情直到 container.url 出现。
    """
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    deadline = asyncio.get_event_loop().time() + wait_seconds
    while asyncio.get_event_loop().time() < deadline:
        try:
            resp = await client.get(
                f"{NSS_API_BASE}/skill/agent/arena/attempt/{attempt_id}/",
                headers=headers,
            )
            resp.raise_for_status()
            attempt = resp.json().get("data", {}).get("attempt", {})
            problem = attempt.get("problem") or {}
            container = problem.get("container") or {}
            urls = container.get("url") or []
            if urls:
                return urls[0]
        except Exception as exc:
            print(f"[workbench] 轮询容器状态异常: {exc}")
        await asyncio.sleep(5)
    return None


async def _prepare_target(
    client: httpx.AsyncClient,
    token: str,
    attempt: dict,
) -> tuple[str, str, Path | None]:
    """为题目准备灵枢目标与说明。

    返回 (target, note, annex_path):
      - 有容器: target = 容器地址（host:port 或 URL），note = "container"
      - 有附件: target = 下载后的文件路径，note = "annex"
      - 皆无:   把题面写成文本文件作目标，note = "content"

    对 pwn/网络题目优先使用容器地址，确保 nc/连接目标传给灵枢；
    若领取时容器未就绪则轮询等待，超时才回退附件。
    使用容器时若同时有附件（如 pwn 二进制），也一并下载，
    annex_path 供注入 goal 供 Agent 本地分析。
    """
    problem = attempt.get("problem") or {}
    container = problem.get("container") or {}
    annex = problem.get("annex") or {}
    attempt_id = attempt.get("id", 0)

    container_urls = container.get("url") or []
    container_enabled = problem.get("container_enabled", False)

    # 附件（如 pwn 二进制）通常仍需本地分析，先尝试下载
    annex_path: Path | None = None
    if annex.get("url"):
        try:
            annex_path = await _download_annex(client, token, attempt_id, annex)
        except Exception as exc:
            print(f"[workbench] 附件下载失败（继续）: {exc}")

    if container_urls:
        return container_urls[0], "container", annex_path

    # 题目声明有容器但 url 尚未出现：轮询等待容器就绪
    if container_enabled:
        print(f"[workbench] 容器未就绪，等待分配（attempt {attempt_id}）...")
        url = await _poll_container_url(client, token, attempt_id)
        if url:
            return url, "container", annex_path
        print("[workbench] 等待超时，回退使用附件")

    if annex_path:
        return str(annex_path), "annex", annex_path

    workdir = ARENA_WORKDIR / f"attempt_{attempt_id}"
    workdir.mkdir(parents=True, exist_ok=True)
    txt = workdir / "problem.txt"
    txt.write_text(
        f"题目: {problem.get('title', '')}\n\n{problem.get('content', '')}",
        encoding="utf-8",
    )
    return str(txt), "content", None


# ── 灵枢 Web 后端客户端 ──

async def _login(api_url: str, username: str, password: str) -> str:
    """登录灵枢 Web 后端，返回 Bearer token。"""
    async with lingshu_async_client(timeout=30.0) as client:
        resp = await client.post(
            f"{api_url}/auth/login",
            json={"username": username, "password": password},
        )
        resp.raise_for_status()
        body = resp.json()
        return body["access_token"]


async def _enabled_model_providers(api_url: str, token: str) -> set[str]:
    """读取 Web 管理中启用的模型 Provider，避免创建任务后才发现配置无效。"""
    headers = {"Authorization": f"Bearer {token}"}
    async with lingshu_async_client(timeout=30.0) as client:
        resp = await client.get(
            f"{api_url}/api/model-providers",
            headers=headers,
        )
        resp.raise_for_status()
        return {
            str(item.get("id") or "").strip().lower()
            for item in resp.json().get("providers", [])
            if str(item.get("id") or "").strip()
        }


async def _start_session(
    api_url: str,
    token: str,
    target: str,
    goal: str,
    provider: str,
    model: str,
    nss_context: dict | None = None,
    thinking: str | None = None,
) -> dict:
    """通过 /api/session/start 创建会话，返回 {session_id, ...}。"""
    headers = {"Authorization": f"Bearer {token}"}
    async with lingshu_async_client(timeout=60.0) as client:
        resp = await client.post(
            f"{api_url}/api/session/start",
            headers=headers,
            json={
                "target": target,
                "goal": goal,
                "provider": provider,
                "model": model,
                # -m 为具体模型名时显式携带思考强度；级别模式由后端按级别映射
                **({"thinking_intensity": thinking} if thinking else {}),
                "nss_context": nss_context,
            },
        )
        resp.raise_for_status()
        return resp.json()


async def _send_message(api_url: str, token: str, session_id: str, content: str) -> dict:
    """向会话发送用户消息（审批决策 / 运行时指令）。"""
    headers = {"Authorization": f"Bearer {token}"}
    async with lingshu_async_client(timeout=30.0) as client:
        resp = await client.post(
            f"{api_url}/api/session/{session_id}/message",
            headers=headers,
            json={"content": content},
        )
        resp.raise_for_status()
        return resp.json()


async def _cancel_session(api_url: str, token: str, session_id: str) -> dict:
    """取消仍在后台运行的 Web 会话并等待清理完成。

    会话已达终态时接口幂等返回原状态（status=completed/failed/...）；
    404 表示会话不存在或已彻底结束。两者都不视为错误。
    """
    headers = {"Authorization": f"Bearer {token}"}
    async with lingshu_async_client(timeout=90.0) as client:
        resp = await client.post(
            f"{api_url}/api/session/{session_id}/cancel", headers=headers,
        )
    if resp.status_code == 404:
        return {"status": "gone", "message": "会话不存在或已结束"}
    resp.raise_for_status()
    return resp.json()


async def _get_session_detail(api_url: str, token: str, session_id: str) -> dict:
    """获取会话详情（含 flag / phase / target_info）。"""
    headers = {"Authorization": f"Bearer {token}"}
    async with lingshu_async_client(timeout=30.0) as client:
        resp = await client.get(f"{api_url}/api/session/{session_id}", headers=headers)
        resp.raise_for_status()
        return resp.json()


async def _stream_events(
    api_url: str,
    token: str,
    session_id: str,
    timeout: int,
):
    """订阅会话 SSE 事件流并实时打印，自动批准攻击阶段。

    Yields:
        (event_type, payload) 直到任务结束或超时。
    """
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "text/event-stream",
    }
    print(f"[workbench] 已创建 Web 会话 {session_id}，开始订阅攻击流程...\n")
    deadline = asyncio.get_event_loop().time() + timeout
    async with lingshu_async_client(timeout=httpx.Timeout(timeout + 30.0, connect=30.0)) as client:
        async with client.stream(
            "GET", f"{api_url}/api/session/{session_id}/stream",
            headers=headers,
        ) as resp:
            resp.raise_for_status()
            async for line in resp.aiter_lines():
                if asyncio.get_event_loop().time() > deadline:
                    print("[workbench] 会话观察超时")
                    break
                if not line.startswith("data:"):
                    continue
                raw = line[5:].strip()
                if not raw:
                    continue
                try:
                    event = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                etype = event.get("type", "")
                yield etype, event


# ── 单题处理 ──

async def _solve_attempt(
    api_url: str,
    web_token: str,
    nss_client: httpx.AsyncClient,
    nss_token: str,
    attempt: dict,
    provider: str,
    model: str,
    retries: int,
    thinking: str | None = None,
) -> bool:
    attempt_id = attempt.get("id")
    problem = attempt.get("problem") or {}
    remaining = attempt.get("remaining_seconds") or 3600
    timeout = max(120, remaining - TTL_MARGIN)

    print(f"\n{'='*60}")
    print(f"[workbench] 题目 #{attempt_id}: {problem.get('title', '未知')}")
    print(f"[workbench] 类型: {problem.get('type_label', '?')} | "
          f"难度分: {problem.get('rating', '?')} | 剩余: {remaining}s")
    print(f"{'='*60}")

    target, note, annex_path = await _prepare_target(nss_client, nss_token, attempt)
    print(f"[workbench] 目标来源: {note} | 目标: {target}")
    if annex_path:
        print(f"[workbench] 附件: {annex_path}")

    # 目标描述：容器（nc/pwn 连接地址）+ 附件（本地二进制分析）。格式要求
    # 必须进入 goal，确保 Brain/Orchestrator/Attack 都能看到，而不只由工作台
    # 在最终提交时补救。
    # 格式口径（2026-11-15 通宵压测复盘）：平台按题目原生格式校验，不限定
    # NSSCTF{} 前缀——Arena 承载 LitCTF 等归档题，换壳提交只会白耗错误次数。
    base_goal = (
        "获取 Flag\n\n"
        "【FLAG 提交硬性要求】平台按题目原生格式校验 flag，不限定 NSSCTF{} 前缀。"
        "发现候选后原样提交：保留其原有前缀（如 flag{...}、LitCTF{...}、NSSCTF{...} 等），"
        "禁止改写大小写、更换或叠加包装壳（如 NSSCTF{LitCTF{...}} 属于错误提交）。"
        "完全没有花括号包裹的裸文本不是完整 flag，应继续分析。"
        "同一候选被判错后，禁止提交其大小写/包装变体——必须寻找新证据得出新内容。\n\n"
        f"【题目】{problem.get('content', '')}"
    )
    if note == "container":
        base_goal += f"\n\n【远程目标】{target}（可用 nc 连接/HTTP 访问）"
    if annex_path:
        base_goal += f"\n\n【本地附件】{annex_path}（pwn/逆向类可结合本地文件分析）"

    goal = base_goal

    nss_context = {
        "attempt_id": attempt_id,
        "token": nss_token,
        "api_base": NSS_API_BASE,
    }

    max_attempts = max(1, retries)
    completed_sessions = 0
    rejected_flags: set[str] = set()
    transient_failures = 0
    # 上一轮是否因观察超时而终止（题目 TTL 基本耗尽，重跑无意义）
    observation_timed_out = False
    print(f"[workbench] 本题按配置最多分析 {max_attempts} 轮")

    for run_idx in range(max_attempts):
        if observation_timed_out:
            print("[workbench] 上一轮观察已超时（题目剩余时间基本耗尽），不再重跑")
            break
        print(f"\n[workbench] 解题第 {run_idx + 1} 轮...")
        # 创建 Web 会话（携带 nss_context，使 Orchestrator 可在线提交 Flag）
        try:
            start = await _start_session(
                api_url, web_token, target, goal, provider, model,
                nss_context=nss_context, thinking=thinking,
            )
        except Exception as exc:
            print(f"[workbench] 创建 Web 会话失败: {exc}")
            if "401" in str(exc):
                print("[workbench] 请检查 --username/--password 或后端 JWT 配置")
            transient_failures += 1
            continue
        session_id = start.get("session_id")
        if not session_id:
            print(f"[workbench] 未返回 session_id: {start}")
            transient_failures += 1
            continue

        # 订阅 SSE，实时展示攻击流程 + 自动批准
        mission_flag: str | None = None
        mission_success: bool | None = None
        mission_phase = "unknown"
        ended = False
        approved = False
        # flag 是否经任务终态确认（flag_found 事件 / 在线提交）；
        # target_info 中途出现的候选不算，超时场景不得据此自动提交
        flag_confirmed = False
        stream_started = asyncio.get_event_loop().time()
        try:
            async for etype, event in _stream_events(api_url, web_token, session_id, timeout):
                agent = event.get("agent", "")
                if etype == "mission_start":
                    print(f"[Web:{session_id}] 🚀 任务启动")
                elif etype == "phase_change":
                    mission_phase = event.get("phase", "unknown")
                    print(f"[Web:{session_id}] 🔄 阶段 → {mission_phase}")
                elif etype in ("text_start", "thinking_start"):
                    print(f"\n[{agent}][{'🧠' if etype.startswith('thinking') else '💬'}] ", end="", flush=True)
                elif etype in ("text_delta", "thinking_delta"):
                    delta = event.get("delta") or event.get("content") or ""
                    print(delta, end="", flush=True)
                elif etype in ("text_end", "thinking_end"):
                    print()
                elif etype == "tool_call_start":
                    print(f"\n🔧 [{agent}] 调用工具: {event.get('tool_name')} ...")
                elif etype == "tool_call_delta":
                    pass
                elif etype == "tool_call_end":
                    print(f"   ✅ [{agent}] 工具完成")
                elif etype == "plan_updated":
                    items = event.get("items", [])
                    print(f"[Web:{session_id}] 📋 计划更新 ({len(items)} 项, phase={event.get('phase')})")
                elif etype == "approval_required":
                    if not approved:
                        print(f"\n[Web:{session_id}] ⛔ 请求攻击阶段批准 → 自动批准")
                        try:
                            response = await _send_message(
                                api_url, web_token, session_id, "批准",
                            )
                            if response.get("status") == "sent":
                                approved = True
                                print(f"[Web:{session_id}] ✅ 自动批准已送达审批通道")
                            else:
                                print(
                                    f"[workbench] 自动批准未被接收: "
                                    f"{response.get('status', response)}",
                                )
                        except Exception as exc:
                            print(f"[workbench] 自动批准失败: {exc}")
                elif etype == "approval_resolved":
                    print(f"[Web:{session_id}] ✅ 审批结果: {event.get('decision')}")
                elif etype == "target_info":
                    if event.get("flag"):
                        mission_flag = event["flag"]
                    print(f"[Web:{session_id}] 🎯 目标信息: 阶段={event.get('phase')} "
                          f"flag={event.get('flag') or '未发现'}")
                elif etype == "flag_found":
                    mission_flag = event.get("flag") or event.get("content")
                    flag_confirmed = True
                    print(f"[Web:{session_id}] 🏁 发现 Flag: {mission_flag}")
                elif etype == "nss_submit":
                    sub_ok = event.get("correct")
                    print(f"[Web:{session_id}] 🎌 NSSCTF 提交: flag={event.get('flag')} "
                          f"{'✅正确' if sub_ok else '❌错误'} "
                          f"剩余错误次数={event.get('remaining_wrong_attempts')}")
                    if sub_ok:
                        mission_flag = event.get("flag") or mission_flag
                        flag_confirmed = True
                elif etype == "message":
                    if event.get("content"):
                        print(f"[{agent}] {event['content']}")
                elif etype == "mission_end":
                    mission_phase = event.get("status") or mission_phase
                    print(f"[Web:{session_id}] 🏁 任务结束: {event.get('status')}")
                    ended = True
                elif etype == "mission_cancelled":
                    print(f"[Web:{session_id}] ⛔ 任务取消: {event.get('message')}")
                    ended = True
                elif etype == "error":
                    print(f"[Web:{session_id}] ❌ 错误: {event.get('message')}")
                if ended:
                    break
        except asyncio.TimeoutError:
            print("[workbench] SSE 观察超时")
        except httpx.HTTPStatusError as exc:
            print(f"[workbench] SSE 请求失败: {exc}")
        except Exception as exc:
            print(f"[workbench] 会话异常: {exc}")

        # 从会话详情补齐 flag 与提交结果（SSE 可能提前断线）
        try:
            detail = await _get_session_detail(api_url, web_token, session_id)
        except Exception:
            detail = {}
        mission_state = detail.get("mission_state") or {}
        nss_submit = mission_state.get("nss_submit")
        if not mission_flag:
            mission_flag = detail.get("flag") or (detail.get("target_info") or {}).get("flag")
        if mission_success is None:
            mission_success = detail.get("success")
        if not mission_phase or mission_phase == "unknown":
            mission_phase = detail.get("phase") or "unknown"

        terminal_phases = {"COMPLETED", "FAILED", "CANCELLED", "completed", "failed", "cancelled"}
        reached_terminal = ended or mission_phase in terminal_phases
        # 观察窗口是否耗尽（区别于 SSE 提前断流：断流后会话仍在正常推进）
        observation_timed_out = (
            asyncio.get_event_loop().time() - stream_started >= timeout - 5
        )

        # 会话未到终态（观察超时/断流）→ 立即取消后台会话：
        # 1) 仍在运行的 Orchestrator 可能越时后迟到调用 submit_nss_flag，
        #    自动提交未验证候选消耗错误次数；
        # 2) 不取消会遗留僵尸会话——工作台拿了新题后旧会话仍在消耗资源。
        if not reached_terminal:
            print(f"[workbench] 会话未到终态（{'观察超时' if observation_timed_out else 'SSE 断流'}），取消后台会话...")
            try:
                cancel_result = await _cancel_session(api_url, web_token, session_id)
                status = cancel_result.get("status", "?")
                print(f"[Web:{session_id}] ⛔ 会话取消结果: {status}")
                if status == "cancelled":
                    mission_phase = "cancelled"
            except Exception as exc:
                print(f"[workbench] 取消会话失败（可能刚好自行结束）: {exc}")

        # 提交门槛：flag 必须经任务终态确认（completed 阶段 / flag_found /
        # Orchestrator 在线提交），否则只当中途候选，绝不自动提交。
        flag_confirmed = (
            flag_confirmed
            or mission_phase in {"COMPLETED", "completed"}
            or bool(nss_submit)
        )

        # 有效分析判定：真实终态、全程观察到超时（TTL 耗尽）、或有在线提交/
        # 已确认 flag 证据（SSE 断流但任务实际完成）。被我们主动取消且
        # 未超时的会话不算——题目还有时间，应重试而非放弃。
        if reached_terminal or observation_timed_out or nss_submit or (flag_confirmed and mission_flag):
            completed_sessions += 1
        else:
            transient_failures += 1
            print("[workbench] 本轮会话未确认终态，不计入有效分析")

        print(f"\n[workbench] Web 会话结束: 阶段={mission_phase} success={mission_success}")

        # Orchestrator 已在线提交并判定正确 → 直接成功，不再重复提交
        if nss_submit and nss_submit.get("correct"):
            print(f"[workbench] ✅ Orchestrator 已提交正确 Flag: {nss_submit.get('flag')}")
            return True

        raw_flag = mission_flag or ((nss_submit or {}).get("flag") if nss_submit else "") or ""
        flag = _extract_nss_flag(raw_flag)
        if raw_flag and not flag:
            preview = str(raw_flag).strip()[:80]
            print(f"[workbench] ⚠️ 候选 FLAG 格式无效，不提交以免消耗错误次数: {preview}")
            goal = (
                f"{base_goal}\n\n"
                f"【第 {run_idx + 1} 轮反馈】上轮候选『{preview}』未检测到 `前缀{{内容}}` "
                "结构的完整 flag，未提交。必须继续求解，给出带原生前缀包装的完整候选。"
            )
            continue

        if flag and not flag_confirmed:
            # 超时/取消场景下的中途候选：未经验证，不自动提交。
            # 把候选喂回下一轮，让专家优先验证它而不是从头再来。
            print(
                f"[workbench] ⏸ 候选『{flag}』未经任务终态确认"
                f"（{'观察超时' if observation_timed_out else '会话被取消/断流'}），不自动提交"
            )
            goal = (
                f"{base_goal}\n\n"
                f"【第 {run_idx + 1} 轮反馈】上轮会话未到终态即被取消，"
                f"存在未验证候选『{flag}』。请优先快速验证该候选：验证通过立即提交，"
                "不通过则换思路重新分析，禁止直接原样提交未验证候选。"
            )
            continue

        if flag:
            # Orchestrator 已提交过同一错误 flag → 避免重复消耗错误次数
            if nss_submit and nss_submit.get("flag") == flag and not nss_submit.get("correct"):
                print(f"[workbench] ⏭ Orchestrator 已判定该 flag 错误，跳过重复提交: {flag[:16]}...")
            else:
                print(f"[workbench] 提交 flag: {flag[:16]}...")
                try:
                    data = await _nss_request(
                        nss_client, "POST",
                        f"/skill/agent/arena/attempt/{attempt_id}/submit/",
                        nss_token, {"flag": flag},
                    )
                except Exception as exc:
                    print(f"[workbench] 提交失败: {exc}")
                    transient_failures += 1
                    goal = (
                        f"{base_goal}\n\n【第 {run_idx + 1} 轮反馈】候选『{flag}』提交接口异常，"
                        "请复核候选并继续分析，不要放弃题目。"
                    )
                    continue
                if data.get("correct"):
                    print(f"[workbench] ✅ Flag 正确！"
                          f"剩余错误次数: {data.get('remaining_wrong_attempts', '?')}")
                    return True
                print(f"[workbench] ❌ Flag 错误。"
                      f"剩余错误次数: {data.get('remaining_wrong_attempts', '?')}")
            rejected_flags.add(flag)
            # 重试时通过 goal 追加提示，避免重复提交同一 flag
            goal = (
                f"{base_goal}\n\n"
                f"【第 {run_idx + 1} 轮反馈】候选『{flag}』已被平台判为错误，禁止重复提交。"
                f"目前已排除: {', '.join(sorted(rejected_flags))}。请换思路重新分析。"
            )
            continue

        if not mission_success:
            print("[workbench] 任务未成功，未能捕获 flag")
        else:
            print("[workbench] 任务标记成功但未捕获 flag")

    # 放弃前重新查询平台状态。只要按配置完成了至少一轮有效会话、题目仍为
    # active 且尚有错误次数即可主动放弃；登录/会话/API 等瞬态故障不应让
    # 一道尚未被实际分析的题目被误判为无法解出。
    if completed_sessions == 0:
        print(
            f"[workbench] 未完成有效分析（瞬态故障 {transient_failures} 次），"
            "保留本题供下次继续，不主动放弃"
        )
        return False

    try:
        latest_data = await _nss_request(
            nss_client, "GET", f"/skill/agent/arena/attempt/{attempt_id}/", nss_token,
        )
        latest = latest_data.get("attempt") or latest_data
    except Exception as exc:
        print(f"[workbench] 放弃前无法确认题目状态: {exc}；安全起见保留本题")
        return False

    latest_state = latest.get("state_label", "active")
    remaining_seconds = latest.get("remaining_seconds", 0)
    remaining_wrong = max(
        0,
        int(latest.get("max_wrong_count") or 0) - int(latest.get("wrong_count") or 0),
    )
    if latest_state != "active":
        print(f"[workbench] 题目状态已变为 {latest_state}，无需主动放弃")
        return False
    if remaining_seconds <= 0 or remaining_wrong <= 0:
        print(
            f"[workbench] 题目已无可用时间/错误次数（剩余 {remaining_seconds}s，"
            f"剩余错误次数 {remaining_wrong}），不再发送放弃请求"
        )
        return False

    print(
        f"[workbench] 已完成 {completed_sessions} 轮仍未解出，题目仍 active "
        f"（剩余 {remaining_seconds}s / {remaining_wrong} 次错误机会），主动放弃本题"
    )
    try:
        await _nss_request(nss_client, "POST", f"/skill/agent/arena/attempt/{attempt_id}/abandon/", nss_token)
        print("[workbench] 已提交放弃")
    except Exception as exc:
        print(f"[workbench] 放弃请求失败: {exc}")
    return False


async def _play_round(
    api_url: str,
    web_token: str,
    nss_client: httpx.AsyncClient,
    nss_token: str,
    provider: str,
    model: str,
    retries: int,
    thinking: str | None = None,
) -> bool | None:
    """领取/复用一道题并处理。返回 True 解出 / False 未解出 / None 无题。"""
    headers = {"Authorization": f"Bearer {nss_token}", "Content-Type": "application/json"}
    try:
        resp = await nss_client.get(f"{NSS_API_BASE}/skill/agent/arena/current/", headers=headers)
        resp.raise_for_status()
        data = resp.json().get("data", {})
    except Exception as exc:
        print(f"[workbench] 查询当前题目失败: {exc}")
        return None

    attempt = data.get("attempt")
    state = (attempt or {}).get("state_label", "active")
    if attempt is None or state != "active":
        try:
            resp = await nss_client.post(f"{NSS_API_BASE}/skill/agent/arena/next/", headers=headers)
            resp.raise_for_status()
            data = resp.json().get("data", {})
        except Exception as exc:
            print(f"[workbench] 领取题目失败: {exc}")
            return None
        attempt = data.get("attempt")
        state = (attempt or {}).get("state_label", "active")
        if attempt is None or state != "active":
            print("[workbench] 当前无进行中 / 可领取的题目")
            return None

    print(f"[workbench] 当前题目状态: {state} (reused={data.get('reused', False)})")
    return await _solve_attempt(
        api_url, web_token, nss_client, nss_token,
        attempt, provider, model, retries, thinking=thinking,
    )


# ── 主入口 ──

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="灵枢 × NSSCTF Agent Arena 工作台（Web API 版）：领题 → 前端实时看攻击流程 → 提交",
    )
    parser.add_argument(
        "--token", default="",
        help="NSSCTF Agent Token（默认读环境变量 NSSCTF_AGENT_TOKEN，其次用内置默认值）",
    )
    parser.add_argument(
        "--api-url", default=DEFAULT_API_URL,
        help=f"灵枢 Web 后端地址（默认 {DEFAULT_API_URL}）",
    )
    parser.add_argument(
        "--username", default=DEFAULT_USERNAME,
        help=f"Web 登录用户名（默认 {DEFAULT_USERNAME}）",
    )
    parser.add_argument(
        "--password", default=DEFAULT_PASSWORD,
        help="Web 登录密码",
    )
    parser.add_argument(
        "--rounds", type=int, default=1,
        help="要解的题目数量（默认 1）",
    )
    parser.add_argument(
        "--loop", action="store_true",
        help="无限循环领题解题（忽略 --rounds）",
    )
    parser.add_argument(
        "--retries", type=int, default=1,
        help="单题最多解题轮数（最少 1 轮，默认 1；提交错误后可按配置重跑）",
    )
    parser.add_argument(
        "--model", "-m", default=DEFAULT_MODEL or None,
        help=(
            "思考级别（Low/Min/Max，映射该配置对应档位模型；Zhipu/GLM 默认 "
            "Max，其它默认 Min）或具体模型名（如 deepseek-v4-flash-vision-exp）；"
            "也可用 NSS_MODEL_LEVEL 设置"
        ),
    )
    parser.add_argument(
        "--thinking", default=None,
        choices=["off", "low", "medium", "high"],
        help=(
            "思考强度覆盖（off/low/medium/high）。-m 为级别时后端自动映射，"
            "无需传；-m 为具体模型名时建议显式指定（默认 medium）"
        ),
    )
    parser.add_argument(
        "--provider", "-p", default=DEFAULT_PROVIDER,
        help=(
            "模型提供商（默认 deepseek；支持 zhipu、qwen 及 Web 管理中"
            "启用的自定义 Provider，也可用 NSS_LLM_PROVIDER 设置）"
        ),
    )
    return parser


async def main() -> None:
    args = build_parser().parse_args()
    args.provider = str(args.provider).strip().lower()
    if not args.provider:
        raise ValueError("模型 Provider 不能为空")
    args.model = _resolve_model_level(args.provider, args.model)
    nss_token = args.token or os.environ.get("NSSCTF_AGENT_TOKEN") or DEFAULT_TOKEN
    print(f"[workbench] NSSCTF Agent Token: {_mask_token(nss_token)}")
    print(f"[workbench] 灵枢 Web API: {args.api_url} | 模型: {args.provider}/{args.model}")

    # 登录灵枢 Web 后端
    try:
        web_token = await _login(args.api_url, args.username, args.password)
    except Exception as exc:
        raise SystemExit(f"[配置错误] 登录灵枢 Web 后端失败: {exc}") from exc
    print(f"[workbench] 已登录 Web 后端（用户: {args.username}）")

    try:
        enabled_providers = await _enabled_model_providers(
            args.api_url,
            web_token,
        )
    except Exception as exc:
        raise SystemExit(f"[配置错误] 无法读取灵枢模型列表: {exc}") from exc
    if args.provider not in enabled_providers:
        enabled = "、".join(sorted(enabled_providers)) or "无"
        raise SystemExit(
            f"[配置错误] Provider '{args.provider}' 未在 Web 管理中启用；"
            f"当前可用：{enabled}"
        )

    solved = 0
    failed = 0
    round_i = 0
    timeout_cfg = httpx.Timeout(180.0, connect=30.0)
    async with lingshu_async_client(timeout=timeout_cfg) as nss_client:
        while args.loop or round_i < args.rounds:
            round_i += 1
            label = f"第 {round_i} 轮" if args.loop else f"第 {round_i}/{args.rounds} 轮"
            print(f"\n===== {label} =====")
            outcome = await _play_round(
                args.api_url, web_token, nss_client, nss_token,
                args.provider, args.model, args.retries,
                thinking=args.thinking,
            )
            if outcome is None:
                break
            if outcome:
                solved += 1
            else:
                failed += 1

    print(f"\n[workbench] 完成 {round_i} 轮: 解出 {solved} 题，未解出 {failed} 题")
    if args.loop and round_i == 0:
        print("[workbench] 无题目可处理")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n[workbench] 用户中断")
    except (ValueError, RuntimeError) as exc:
        raise SystemExit(f"[配置错误] {exc}") from exc
