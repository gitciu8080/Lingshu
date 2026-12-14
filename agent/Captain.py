"""快速模式指挥官（Blade）：单 Agent 调度 + 按需唤起专家子 Agent。

ZCode 式架构的灵枢实现：指挥官持只读 shell 与 spawn_expert 派工工具，
专家子 Agent 带独立上下文出发、报告文本作为工具结果返回（过程不进
指挥官上下文）。与标准模式（Orchestrator 工作流）完全隔离：本模块
不依赖也不修改 Orchestrator/Brain 的任何代码。
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Awaitable, Callable

import httpx
from agentscope.agent import Agent, ReActConfig
from agentscope.message import UserMsg

from core.version import user_agent, user_agent_compat
from agent.completion import completion_gate
from agent.context import build_agent_context_config
from agent.evidence import register_expert_report
from agent.prompt_loader import load_prompt
from agent.verification import verify_findings
from Tools.tool_catalog import create_tool_catalog_tools
from Tools.tooling import (
    AllowedFunctionTool,
    StrictJSONToolkit,
    create_scoped_shell_tool,
    exempt_wait_iteration,
    run_expert_reply_with_continuation,
)

FAST_CAPTAIN_EXPERT = "Blade - 快速行动指挥官"

# spawn_expert 允许的角色（与 main.py fast 分支装配的专家一一对应）
SPAWN_ROLES: tuple[str, ...] = (
    "attack", "reverse", "triage", "recon", "analysis", "hunt", "detect",
)

_ROLE_DESCRIPTIONS: dict[str, str] = {
    "attack": "攻击专家（按题型 web/pwn/crypto/forensics/misc 自动装配技能）",
    "reverse": "逆向分析专家（IDA/GDB、脱壳、算法还原）",
    "triage": "文件体检专家（解压附件的取证初筛，禁联网）",
    "recon": "网络侦察专家（仅授权目标的被动侦察）",
    "analysis": "漏洞研判专家（CVE 检索与纯推理，不执行命令）",
    "hunt": "威胁狩猎专家（只读检索日志/流量/主机快照，输出时间线与结论）",
    "detect": "检测工程师（写 YARA 规则并用样本自验，闭环交付可复用检测）",
}

_REPORT_LIMIT = 4000


def _bounded_context(mission: Any) -> str:
    """给专家注入的有界事实摘要（专家看不到指挥官对话历史）。"""
    parts: list[str] = [f"任务目标：{(mission.goal or '')[:400]}"]
    if getattr(mission, "findings", None):
        tail = mission.findings[-3:]
        parts.append("近期发现：\n" + "\n".join(
            f"- {str(item.get('report') or item.get('finding') or '')[:300]}"
            for item in tail
        ))
    if getattr(mission, "flag", None):
        parts.append(f"已知 flag 候选：{mission.flag}")
    return "\n".join(parts)


def create_fast_captain_agent(
    model,
    *,
    experts: dict[str, Any],
    mission: Any,
    store: Any,
    event_callback: Callable[..., None] | None,
    target: str,
    workdir: str,
    timeout: int,
    scope_registry: Any = None,
    nss_context: dict | None = None,
    slab_context: dict | None = None,
    max_iters: int = 15,
    offloader: Any = None,
    context_config: Any = None,
    state: Any = None,
    artifact_root: Any = None,
    qa_readonly: bool = False,
    role_locks: dict[str, Any] | None = None,
    verification_runner: Callable[[str], Awaitable[dict]] | None = None,
    user_id: int | None = None,
    judge: Any = None,
) -> Agent:
    """装配快速模式指挥官。

    Args:
        experts: role → LazyAgent（attack/reverse/triage/recon/analysis），
            由 main.py fast 分支用现有专家工厂创建（继承模型分工与预算）。
        mission/store/event_callback: 共享的权威任务状态与事件通道。
        nss_context/slab_context: 平台在线提交上下文（可选）。
    """
    from core.TaskState import Phase  # 延迟导入防环

    # 后台专家状态：同一专家**实例**并发 reply 不安全（Agent state 无并发保护），
    # 因此按实例加锁而不是按 role——本任务只装配单一侦察能力时，triage 与 recon
    # 会指向同一个 LazyAgent，按 role 判忙会让两个角色同时打到同一实例上。
    bg_state: dict[str, Any] = {"ready": [], "running": {}, "busy": {}}
    _BG_LIMIT = 2  # 后台并发专家上限

    def _note_report(role: str, objective: str, report_text: str) -> None:
        trimmed = report_text[:_REPORT_LIMIT] + (
            "\n…（报告已截断，完整内容见会话事件流）"
            if len(report_text) > _REPORT_LIMIT else ""
        )
        bg_state["ready"].append({
            "role": role, "objective": objective[:200], "report": trimmed,
        })

    async def _run_expert(key: str, objective: str, *, background: bool) -> str:
        """执行体：同步路径直接返回报告；后台路径把报告放入待收取队列。"""
        lazy = experts[key]
        expert = await lazy.get()
        # 执行统计：快速模式此前只写审计事件、从不建 Attempt，导致控制台
        # 「轮次」恒为 0。这里与标准模式 dispatch_* 对齐，每次派工记一条。
        attempt = mission.begin_attempt(
            key,
            expert.name,
            target,
            {
                "objective": str(objective)[:500],
                "background": background,
            },
        )
        mission.record(
            "Orchestrator", "expert_dispatched", role=key,
            expert=expert.name, objective=str(objective)[:500],
            background=background, attempt_id=attempt.id,
        )
        store.save(mission)

        async def _reply() -> Any:
            return await run_expert_reply_with_continuation(
                expert,
                UserMsg(
                    name=FAST_CAPTAIN_EXPERT,
                    content=(
                        f"{_bounded_context(mission)}\n\n"
                        f"本轮任务：{str(objective)[:2000]}\n"
                        "完成后立即输出最终报告（结论/证据/下一步），禁止继续调用工具。"
                    ),
                ),
                prefix=f"[{expert.name.split(' ')[0]}] ",
                on_event=event_callback,
                label=expert.name,
            )

        # 共享单实例专家（如 analysis）必须与 Attack/Reserve 用同一把锁，
        # 否则后台并行时会对同一个 Agent 并发 reply。
        lock = (role_locks or {}).get(key)
        try:
            if lock is None:
                report = await _reply()
            else:
                async with lock:
                    report = await _reply()
        except Exception as exc:  # noqa: BLE001 - 专家失败返回给指挥官决策
            mission.record("Orchestrator", "expert_failed", role=key, error=str(exc)[:300])
            mission.finish_attempt(attempt, "failure", f"专家执行失败: {exc}"[:600])
            store.save(mission)
            return f"专家执行失败：{exc}。请调整目标重派或换角色。"
        report_text = str(report or "").strip()
        # 报告即结论：每份专家报告都登记证据（此前只登记 flag 候选，fast 任务
        # 虽有哈希事件链却无法按证据回溯）。侦察/体检类报告额外做确定性事实与
        # 资产抽取——与标准模式 dispatch_recon 的登记语义对齐。
        registration = register_expert_report(
            mission,
            store,
            source=f"fast:{key}",
            kind="expert_report",
            report=report_text,
            category=str((mission.category_decision or {}).get("primary") or ""),
            confidence=0.8,
            finding_label=f"Fast/{key}",
            extract_signal_facts=key in {"recon", "triage"},
            extract_asset_records=key in {"recon", "triage"},
            # 攻击报告里的 URL 是端点层最有价值的来源（打过哪个路径、什么状态码）
            extract_endpoint_records=key in {"recon", "triage", "attack"},
            default_host=target,
            checkpoint_reason=f"fast_expert_report_{key}",
        )
        flag_match = re.search(
            r"(?:[A-Za-z0-9_]+)?flag\{[^{}\r\n]+\}", report_text, re.IGNORECASE,
        )
        if flag_match and not mission.flag:
            mission.add_fact(
                f"专家报告中发现 Flag 候选: {flag_match.group(0)}", "fast_mode",
                [registration["evidence_id"]], confidence=0.85,
            )
            store.save(mission)
        # 执行统计收尾：有报告即成功（信息增益按有无 flag 候选分档）
        mission.finish_attempt(
            attempt,
            "success" if report_text else "failure",
            (report_text or "专家未返回报告")[:600],
            evidence_ids=[registration["evidence_id"]],
            information_gain="high" if flag_match else ("medium" if report_text else "none"),
        )
        if background:
            mission.record(
                "Orchestrator", "expert_completed", role=key,
                objective=str(objective)[:200], report_chars=len(report_text),
            )
            store.save(mission)
            _note_report(key, objective, report_text or "（专家未返回报告）")
            return ""  # 后台路径不直接回传，由 check_experts 收取
        if len(report_text) > _REPORT_LIMIT:
            return report_text[:_REPORT_LIMIT] + "\n…（报告已截断，完整内容见会话事件流）"
        return report_text or "（专家未返回报告，请重派或换角色）"

    async def _background_worker(handle: str, key: str, objective: str) -> None:
        # busy 占位由 spawn_expert 在 create_task 前完成，这里只负责释放。
        instance_key = id(experts[key])
        try:
            await _run_expert(key, objective, background=True)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - 后台失败必须可收取（20261115 复盘：
            # _run_expert 里的异常若逃出任务，ready 永远为空，check_experts 显示
            # "当前没有后台专家任务"，指挥官会无限重派同一角色）
            mission.record(
                "Orchestrator", "expert_failed", role=key, error=str(exc)[:300],
                background=True,
            )
            store.save(mission)
            _note_report(key, objective, f"[后台执行失败] {exc}")
        finally:
            bg_state["busy"].pop(instance_key, None)
            bg_state["running"].pop(handle, None)

    async def spawn_expert(role: str, objective: str, background: bool = False) -> str:
        """派出专家子 Agent 执行一个聚焦任务并返回其最终报告。

        Args:
            role: 专家角色，可选 attack/reverse/triage/recon/analysis。
            objective: 一句话聚焦目标，必须自包含（专家看不到指挥官对话）。
            background: True 时立即返回句柄、专家转入后台执行（不同实例可
                并行）；报告完成后经 check_experts 收取。同一实例同一时刻
                只能执行一个任务。
        """
        key = str(role or "").strip().lower()
        if key not in experts:
            return (
                f"未知角色 “{role}”。可用角色："
                + "；".join(f"{r}（{_ROLE_DESCRIPTIONS[r]}）" for r in SPAWN_ROLES if r in experts)
            )
        if not str(objective or "").strip():
            return "objective 不能为空：请给出一句自包含的聚焦任务描述。"
        occupant = bg_state["busy"].get(id(experts[key]))
        if occupant is not None:
            if occupant == key:
                return (
                    f"专家 {key} 正在执行任务（同一专家不能并行处理两个任务）。"
                    "请改派其它角色，或调用 check_experts(wait=true) 等待其完成。"
                )
            return (
                f"专家 {key} 与正在执行的 {occupant} 指向同一个 Agent 实例"
                "（本任务只装配了一个可用侦察能力），不能并行。"
                "请先 check_experts(wait=true) 收取报告，或改派其它角色。"
            )
        if background:
            if len(bg_state["running"]) >= _BG_LIMIT:
                return (
                    f"后台专家已达并发上限（{_BG_LIMIT}）。请先调用 check_experts "
                    "收取已完成报告，或等待运行中的任务结束。"
                )
            handle = f"{key}#{len(bg_state['running']) + len(bg_state['ready']) + 1}"
            # 占位必须在 create_task 之前：worker 要等到下一次事件循环才真正
            # 开始执行，同一批工具调用里紧接着派另一个角色会看到"实例空闲"，
            # 两个任务打同一实例——这正是按实例互斥要挡的并发。
            bg_state["busy"][id(experts[key])] = key
            try:
                task = asyncio.create_task(
                    _background_worker(handle, key, str(objective)),
                    name=f"fast-expert:{handle}",
                )
            except Exception:
                bg_state["busy"].pop(id(experts[key]), None)
                raise
            bg_state["running"][handle] = {
                "role": key, "objective": str(objective)[:200], "task": task,
            }
            return (
                f"已转入后台执行：{handle}（{key}）。"
                "你可以继续派其它角色的专家或做只读查验；"
                "用 check_experts(wait=true) 等待并收取报告。"
            )
        try:
            return await _run_expert(key, str(objective), background=False)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - 同步派遣的意外异常转为可读错误
            # （20261115 复盘：experts 表存在非 LazyAgent 条目时裸 AttributeError
            # 直接喷给指挥官，消耗迭代预算且无行动指引）
            # 这里不碰 attempt：走到外层异常说明失败发生在 _run_expert 建
            # Attempt 之前（如 lazy.get() 失败），没有可收尾的记录。
            mission.record("Orchestrator", "expert_failed", role=key, error=str(exc)[:300])
            store.save(mission)
            return (
                f"专家执行失败：{exc}。请调整目标重派（可换角色），或自行用只读 shell 推进。"
            )

    async def check_experts(
        wait: bool = False, timeout: int = 240, **kwargs: Any,
    ) -> str:
        """收取后台专家的报告。

        Args:
            wait: True 时等待至少一份报告完成（有界超时）再返回。
            timeout: 等待上限秒数（10~600）。
        """
        # 等待豁免：本工具真正的产出是"专家干完活"，不是指挥官推理。等待
        # 期间把本轮 iteration 退回一格，避免专家越能干、指挥官预算掉得越快。
        # 注入参数经 **kwargs 接收——FunctionTool 从签名生成 pydantic schema，
        # 下划线开头的具名参数会被拒绝。
        _agent_state = kwargs.get("_agent_state")
        if wait:
            exempt_wait_iteration(_agent_state)
        if wait and not bg_state["ready"]:
            running = [entry["task"] for entry in bg_state["running"].values()
                       if not entry["task"].done()]
            if running:
                bounded = max(10, min(int(timeout), 600))
                done, _pending = await asyncio.wait(
                    running, timeout=bounded, return_when=asyncio.FIRST_COMPLETED,
                )
        ready = bg_state["ready"]
        # 轮询退避（20261115 复盘）：wait=false 且无就绪报告但有任务在跑时，
        # 原实现立即返回"暂无"——指挥官每 5-10 秒重查一次，每次白烧一个迭代
        # 却零专家推进（失败会话 34 次轮询零收敛）。就地等 20 秒再复查，
        # 把死迭代变成专家的真实工作时间。
        if not ready and bg_state["running"]:
            try:
                await asyncio.sleep(20)
            except asyncio.CancelledError:
                raise
            ready = bg_state["ready"]
        bg_state["ready"] = []
        running_now = {
            handle: f"{info['role']}：{info['objective']}"
            for handle, info in bg_state["running"].items()
            if not info["task"].done()
        }
        if not ready:
            if running_now:
                lines = "\n".join(f"- {h}（{t}）" for h, t in running_now.items())
                return f"暂无已完成的报告。仍在运行：\n{lines}"
            return "当前没有后台专家任务（用 spawn_expert(background=true) 派出）。"
        parts = [f"已收取 {len(ready)} 份报告："]
        for item in ready:
            parts.append(
                f"\n===== [{item['role']}] {item['objective']} =====\n{item['report']}"
            )
        if running_now:
            lines = "\n".join(f"- {h}（{t}）" for h, t in running_now.items())
            parts.append(f"\n仍在运行：\n{lines}")
        return "\n".join(parts)

    async def fast_complete_mission(flag: str = "", success: bool = True, reason: str = "") -> str:
        """收尾任务：拿到 flag 立即调用（success=False 表示放弃/失败）。

        success=True 需要至少一条独立重放通过的发现；CTF 可用有效 flag。
        未满足时返回拒绝文案，指挥官应继续验证或以 success=False 收尾。
        """
        if mission.phase in {Phase.COMPLETED, Phase.FAILED, Phase.CANCELLED}:
            return "任务已处于终态。"
        # 与标准模式同一套验证 + 闸门：先重放，再判 IR/等保/验证闭环。
        try:
            verification_note = await verify_findings(mission, verification_runner)
        except Exception:  # noqa: BLE001 — 验证器异常不阻断收尾
            mission.record("Orchestrator", "finding_verification_error")
            verification_note = ""
        if verification_note:
            mission.summary = (mission.summary + verification_note)[:20000]
        submitted_flag = str(flag or "").strip()
        if submitted_flag:
            mission.flag = submitted_flag
        gate_message = completion_gate(mission, success)
        if gate_message is not None:
            return gate_message
        if submitted_flag:
            mission.success = True
            mission.transition(Phase.COMPLETED, "fast_mode_complete")
        elif success:
            mission.success = True
            mission.transition(Phase.COMPLETED, "fast_mode_complete_no_flag")
        else:
            mission.success = False
            mission.summary = str(reason or "")[:2000] or mission.summary
            mission.transition(Phase.FAILED, "fast_mode_abandoned")
        mission.record(
            "Orchestrator", "fast_mode_complete",
            success=mission.success, flag=mission.flag or "",
        )
        store.save(mission)
        if event_callback is not None and mission.flag:
            event_callback("flag_found", flag=mission.flag)
        return (
            f"任务已收尾：success={mission.success}, flag={mission.flag or '无'}。"
            "本轮回复不再调度任何专家。"
        )

    def _submit_to_platform(context: dict, flag: str, *, slab: bool) -> dict:
        """NSS / slab 平台在线判定（correct/wrong/网络错误）。"""
        if slab:
            url = f"{str(context.get('api_base', '')).rstrip('/')}/api/flag/submit"
            headers = {
                "Authorization": f"Bearer {context.get('token', '')}",
                # 平台 WAF 只放行 curl 系 UA；保留 curl 子串并带上灵枢标识
                "User-Agent": user_agent_compat("curl/8.5.0"),
                "Content-Type": "application/json",
            }
            payload: dict[str, Any] = {"flag": flag, "challenge_id": context.get("challenge_id")}
        else:
            url = (
                f"{str(context.get('api_base', '')).rstrip('/')}"
                f"/skill/agent/arena/attempt/{context.get('attempt_id')}/submit/"
            )
            headers = {
                "Authorization": f"Bearer {context.get('token', '')}",
                "Content-Type": "application/json",
                "User-Agent": user_agent(),
            }
            payload = {"flag": flag}
        response = httpx.post(url, headers=headers, json=payload, timeout=60)
        response.raise_for_status()
        return response.json()

    async def fast_submit_flag(flag: str) -> str:
        """向任务绑定的夺旗平台在线提交 flag（NSS / DASCTF slab）。"""
        value = str(flag or "").strip()
        if not value:
            return "flag 不能为空。"
        context = nss_context or slab_context
        if context is None:
            return "本任务未绑定在线平台，请改用 fast_complete_mission。"
        if nss_context and not value.startswith(("NSSCTF{", "flag")):
            return "NSS 平台要求 flag 以 NSSCTF{ 或 flag 开头，请核对候选值。"
        try:
            result = _submit_to_platform(context, value, slab=bool(slab_context and not nss_context))
        except Exception as exc:  # noqa: BLE001
            return f"提交请求失败：{exc}。请稍后重试或改用 fast_complete_mission。"
        correct = bool(
            result.get("correct") or result.get("data", {}).get("correct")
            or str(result.get("status", "")).lower() in {"correct", "success"}
        )
        if correct:
            if mission.phase not in {Phase.COMPLETED, Phase.FAILED, Phase.CANCELLED}:
                mission.flag = value
                mission.success = True
                mission.transition(Phase.COMPLETED, "platform_flag_correct")
                mission.record("Orchestrator", "fast_mode_flag_correct", flag=value)
                store.save(mission)
            if event_callback is not None:
                event_callback("flag_found", flag=value)
            return "平台判定正确，任务已完成。无需再做任何操作。"
        mission.record(
            "Orchestrator", "fast_mode_flag_wrong", flag=value,
            response=str(result)[:300],
        )
        store.save(mission)
        return "平台判定错误：flag 不正确。请继续解题，不要重复提交该值。"

    if qa_readonly:
        # 复盘问答模式（任务终态后追问）：指挥官的全部工具（派工/收取/
        # 收尾/提交/只读 shell）都不注册，纯凭记忆中的完整执行过程回答。
        qa_agent = Agent(
            name=FAST_CAPTAIN_EXPERT,
            system_prompt=(
                load_prompt("FAST_CAPTAIN")
                + "\n\n（复盘问答模式）任务已进入终态：你现在是复盘问答助手，"
                "基于你记忆中的完整解题过程回答操作员提问（专家报告结论、"
                "Flag 的由来、关键步骤与失败尝试等）。所有工具已移除，"
                "直接根据记忆回答，不要声称要去执行任何操作。"
            ),
            model=model,
            toolkit=StrictJSONToolkit(tools=[]),
            react_config=ReActConfig(
                max_iters=max_iters, interruption_raise_cancelled_error=True,
            ),
            offloader=offloader,
            context_config=context_config,
            state=state,
        )
        qa_agent._lingshu_bg = bg_state
        return qa_agent

    tools: list[AllowedFunctionTool] = [
        AllowedFunctionTool(
            spawn_expert,
            name="spawn_expert",
            description=(
                "派出专家子 Agent 执行聚焦任务并返回其报告。"
                "background=true 时转入后台执行（不同角色可并行），报告用 check_experts 收取；"
                "同一角色同一时刻只能执行一个任务。"
            ),
            is_concurrency_safe=False,
        ),
        AllowedFunctionTool(
            check_experts,
            name="check_experts",
            description=(
                "收取后台专家的报告；wait=true 时等待至少一份完成（timeout 秒，默认 240）。"
                "立即模式返回全部已完成报告与运行中清单。"
            ),
            is_concurrency_safe=False,
            # 等待类工具：注入 agent state 以便等待期间豁免迭代消耗
            is_state_injected=True,
        ),
        AllowedFunctionTool(
            fast_complete_mission,
            name="fast_complete_mission",
            description="收尾任务：拿到 flag 立即调用（flag 参数）；明确无法解出时 success=False 放弃。",
            is_concurrency_safe=False,
        ),
        create_scoped_shell_tool(
            target, workdir, timeout, registry=scope_registry,
            role="captain", artifact_root=artifact_root, read_only=True, judge=judge,
        ),
        *create_tool_catalog_tools("recon", categories={"recon"}),
    ]
    # 跨任务资产索引：同目标历史台账可显式导入（只读摘要已在首轮指令里）
    try:
        from Tools.PriorAssets import create_prior_assets_tool

        tools.append(create_prior_assets_tool(
            mission,
            user_id=user_id,
            current_session_id=str(getattr(mission, "session_id", "") or ""),
        ))
    except Exception:  # noqa: BLE001 — 索引缺失不影响主工具面
        pass
    # 处置通道（IR）：与标准模式共用同一个工具工厂。此前 Captain 完全拿不到
    # 处置工具，而 IR 收尾闸门对「目标要求清除/加固」强制要求一条复测通过的
    # 处置动作——fast+IR 必然无法成功收尾。
    if str(getattr(mission, "mission_mode", "") or "") == "incident_response":
        from Tools.ContainmentTool import create_containment_tools

        tools.extend(create_containment_tools(
            mission=mission,
            store=store,
            scope_registry=scope_registry,
            event_callback=event_callback,
        ))
    # C2 与标准模式共用同一个工具工厂；授权只在创建任务时勾选（c2_approved）。
    # 工具存在 ≠ 可用：动作层还会校验授权与会话目标范围。
    if (mission.mission_mode or "ctf") in {
        "ctf", "authorized_pentest", "hybrid_taskbook",
    }:
        from Tools.C2Tool import create_c2_tool

        tools.append(create_c2_tool(
            mission=mission,
            store=store,
            scope_registry=scope_registry,
            workspace_root=artifact_root,
        ))
    if nss_context or slab_context:
        tools.append(AllowedFunctionTool(
            fast_submit_flag,
            name="submit_flag",
            description="向任务绑定的夺旗平台（NSS/DASCTF）在线提交 flag 并获得判定。",
            is_concurrency_safe=False,
        ))

    prompt = load_prompt("FAST_CAPTAIN")
    prompt += "\n## 本轮可用专家\n" + "\n".join(
        f"- `{role}`：{_ROLE_DESCRIPTIONS[role]}" for role in SPAWN_ROLES if role in experts
    )
    if nss_context or slab_context:
        prompt += (
            "\n\n本任务绑定在线夺旗平台：拿到 flag 候选后**优先调用 submit_flag**"
            "在线判定（判对即完成任务）；判错则继续解题。\n"
            "平台格式要求：NSS 以 NSSCTF{ 或 flag 开头。"
        )
    agent = Agent(
        name=FAST_CAPTAIN_EXPERT,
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
    # 主循环窥视通道：后台报告就绪时注入"调用 check_experts"提示。
    agent._lingshu_bg = bg_state
    return agent
