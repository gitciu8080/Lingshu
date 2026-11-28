"""Orchestrator：唯一可以修改任务状态的战术决策核心。"""
from agent.prompt_loader import load_prompt
import asyncio
import httpx
import re
from collections.abc import Awaitable, Callable
from typing import Any
from datetime import datetime
from agentscope.agent import Agent, ReActConfig
from agentscope.message import UserMsg

from Tools.AgenticMemory import (
    create_query_memory_tool,
    extract_lessons,
    save_mission,
)
from core.TaskState import (
    _ALLOWED_TRANSITIONS,
    MissionState,
    MissionStore,
    Phase,
    normalize_flag_key,
)
from Tools.fingerprint import (
    compute_action_fingerprint,
    error_type,
    mark_plan_item_blocked,
    should_meltdown,
)
from Tools.Plan import (
    create_add_plan_tool,
    create_delete_plan_tool,
    create_list_plan_tool,
    create_update_plan_tool,
    push_plan_update,
)
from Tools.ScopeRegistry import ScopeRegistry
from Tools.tooling import (
    AgentMaxIterationsError,
    StrictJSONToolkit,
    AllowedFunctionTool,
    reset_expert_context,
    run_interruptible_agent_reply,
    run_expert_reply_with_continuation,
)
from Tools.workspace_tools import create_workspace_tools
# 框架压缩摘要的签名字段（默认 SummarySchema + 本项目 SUMMARY_SCHEMA）。
# dispatch/派遣路径捕获到这些字段的 KeyError 时，说明是"上下文压缩结构化
# 摘要缺字段"而非专家响应协议问题——重置专家上下文自愈而非循环重试。
COMPRESSION_SUMMARY_FIELDS = frozenset({
    "task_overview", "current_state", "important_discoveries",
    "next_steps", "context_to_preserve",
    "authorized_scope", "approval_status", "plan_items",
    "evidence_paths", "failed_fingerprints", "flag_submission",
    "key_runtime_state", "next_action",
})

from agent.experts import ORCHESTRATOR_EXPERT
from agent.categorize import (
    CategoryDecision,
    evaluate_reclassification,
    extract_assets,
    extract_endpoints,
    extract_iocs,
    extract_verdicts,
    extract_recon_signals,
    extract_verify_block,
    verify_output_matches,
)


ORCHESTRATOR_SYS_PROMPT = load_prompt("ORCHESTRATOR")

# 攻击/利用类动作关键词：objective 命中即视为进入攻击阶段，
# 未获人工批准时被 dispatch_attack 兜底闸门拦截（含后渗透/横向类动作）。
_EXPLOITATION_KEYWORDS = (
    "exploit", "验证", "利用", "访问", "shell", "flag", "提权",
    "后渗透", "横向",
)
# 后渗透阶段触发词：objective 命中且当前处于 EXPLOITATION 时迁入 POST_EXPLOITATION。
_POST_EXPLOITATION_TRIGGERS = ("flag", "post", "提权", "后渗透", "横向")

# IR 阶段推进判词（incident_response 专属；由 dispatch 报告/目标文本命中）
_IR_CONTAINMENT_TRIGGERS = ("遏制", "containment", "隔离", "断网", "封禁", "封堵")
_IR_ERADICATION_TRIGGERS = ("根除", "eradication", "清除后门", "清除恶意", "删除持久化")
_IR_RECOVERY_TRIGGERS = ("恢复", "recovery", "加固", "复查", "复测", "确认无残留")

_IR_PHASES = {
    Phase.IR_IDENTIFICATION, Phase.IR_CONTAINMENT,
    Phase.IR_ERADICATION, Phase.IR_RECOVERY,
}


def _register_endpoints(
    mission: MissionState,
    report: str,
    *,
    source: str,
    evidence_id: str,
) -> int:
    """把报告里的 URL / METHOD+路径 确定性登记为端点记录，返回新增条数。

    资产台账只到 host:port，报告里的发现因此回连不到具体 URL。端点层的职责
    就是把「哪台机器的哪个路径、什么方法、什么状态码、什么标题」记下来。
    """
    before = len(mission.endpoints)
    default_host = str((mission.target_spec or {}).get("host") or mission.target or "")
    for endpoint in extract_endpoints([report], default_host=default_host):
        mission.add_endpoint(
            endpoint["host"],
            path=endpoint["path"],
            method=endpoint["method"],
            port=endpoint.get("port"),
            scheme=endpoint.get("scheme", "http"),
            status=endpoint.get("status"),
            title=endpoint.get("title", ""),
            params=endpoint.get("params") or [],
            source=source,
            evidence_ids=[evidence_id],
        )
    return len(mission.endpoints) - before


def _auto_expand_scope_for_asset(
    mission: MissionState,
    scope_registry: ScopeRegistry | None,
    host: str,
    *,
    evidence_note: str = "",
) -> bool:
    """测绘发现的主机自动扩容（严格边界）。

    - 已可测（在白名单或已授权网段内）→ False，无需动作；
    - mission.auto_scope_expand 为 False（默认）→ False，走人工审批链；
    - 仅 RFC1918 私网 IPv4 且 mission_mode ∈ {mlps, authorized_pentest,
      hybrid_taskbook} → add_ip(approved_by="auto:mission-flag")；
    - 公网地址/主机名/其他模式永不自动扩容（公网资产一律人工审批）。
    """
    import ipaddress as _ipaddress

    if scope_registry is None or not getattr(mission, "auto_scope_expand", False):
        return False
    if mission.mission_mode not in {"mlps", "authorized_pentest", "hybrid_taskbook"}:
        return False
    host = str(host or "").strip()
    try:
        addr = _ipaddress.ip_address(host)
    except ValueError:
        return False            # 主机名走人工审批
    if not addr.is_private or addr.is_loopback:
        return False            # 公网/回环永不自动扩容
    if scope_registry.is_ip_allowed(host):
        return False            # 已在白名单或授权网段内
    scope_registry.add_ip(
        host,
        evidence=f"测绘发现自动扩容（auto_scope_expand）{evidence_note}"[:400],
        approved_by="auto:mission-flag",
    )
    mission.record("Orchestrator", "scope_auto_expanded",
                   host=str(addr), source="asset_mapping")
    return True


def mlps_completion_gate(mission: MissionState, success: bool) -> str | None:
    """等保测评收尾闸门：success 需 ≥10 条测评单元判定 + 资产台账非空。

    机序判据（防 LLM 自评放水）；返回 None 放行，否则返回补充指引。
    """
    if not success or mission.mission_mode != "mlps":
        return None
    verdicts = [
        fact for fact in mission.facts
        if str(fact.category or "") == "verdict"
    ]
    if len(verdicts) >= 10 and mission.assets:
        return None
    missing = []
    if len(verdicts) < 10:
        missing.append(
            f"测评单元判定仅 {len(verdicts)} 条（需 ≥10 条，形如"
            "『身份鉴别-a: 符合/部分符合/不符合』的结论）")
    if not mission.assets:
        missing.append("资产台账为空（需先完成测绘并登记测评对象）")
    return (
        "[等保判据未满足] 以成功收尾需要：\n- " + "\n- ".join(missing)
        + "\n请继续对测评对象执行核查（可再派 Attack/Triage），"
        "或以 success=false 记录当前进度。"
    )


def ir_completion_gate(mission: MissionState, success: bool) -> str | None:
    """IR 收尾闸门：success=True 需 ≥3 步时间线 + ≥1 条 IOC 事实。

    机序化判据（杜绝 LLM 自评放水）；返回 None 表示放行，否则返回
    拒绝文案（complete_mission 原样回给 Orchestrator）。
    """
    if not success or mission.mission_mode != "incident_response":
        return None
    has_ioc = any(
        str(fact.category or "") == "ioc" for fact in mission.facts)
    timeline_steps = len(mission.attack_chain or [])
    if timeline_steps >= 3 and has_ioc:
        return None
    missing = []
    if timeline_steps < 3:
        missing.append(
            f"事件时间线仅 {timeline_steps} 步（需 ≥3：入口→动作→影响）")
    if not has_ioc:
        missing.append("尚无 IOC 事实（需在报告中给出外部 IP/域名/样本哈希）")
    return (
        "[IR 判据未满足] 应急响应任务以成功收尾需要：\n- "
        + "\n- ".join(missing)
        + "\n请继续补全研判（可再派专家分析日志/样本），"
        "或改用 success=false 记录未完成结论。"
    )

# 报告回灌指挥官上下文的字符上限：全文已按原顺序登记 Evidence/findings，
# 超限只回灌截断版，指挥官需要细节时经 view_evidence 按需检索原文。
# 上限取 3000：orchestrator 的 tool_result_limit=2400 est-token（≈bytes/4），
# 3000 汉字≈9000 bytes≈2250 est-token < 2400，回灌不再必然触发框架层的
# 二次截断与 offload 文件（498e11b4 复盘：offload 路径诱惑引发裸 Read 正文）。
_REPORT_RETURN_LIMIT = 3000
# 分档上限（本地/云端，2026-11-15 一刀切排查）：云端 orchestrator 的
# tool_result_limit 放大后，报告回灌可携带更多细节，减少 view_evidence
# 二次检索轮次；12000 字符与 est-token ×4 放大同比例。
_REPORT_RETURN_LIMIT_CLOUD_CAP = 12_000


def report_return_limit(tier_scale: float = 1.0) -> int:
    """按端点分档返回报告回灌上限（本地 3000 / 云端 ×4，cap 12000）。"""
    return min(
        int(_REPORT_RETURN_LIMIT * max(1.0, tier_scale)),
        _REPORT_RETURN_LIMIT_CLOUD_CAP,
    )


def _bounded_report(report: str, *, limit: int | None = None) -> str:
    cap = _REPORT_RETURN_LIMIT if limit is None else max(1, int(limit))
    text = str(report or "")
    if len(text) <= cap:
        return text
    return text[:cap] + (
        f"\n…（报告已截断，全文 {len(text)} 字符已登记 Evidence；"
        "需要细节时调用 view_evidence 按关键词检索证据原文。）"
    )


def create_orchestrator_agent(
    model,
    recon_agent: Agent,
    attack_agent: Agent,
    reserve_agent: Agent,
    mission: MissionState,
    store: MissionStore,
    event_callback: Callable[[str, dict[str, Any]], None] | None = None,
    approval_callback: Callable[[str, dict | None], Awaitable[bool | dict[str, Any]]] | None = None,
    scope_registry: ScopeRegistry | None = None,
    scope_auditor: Agent | None = None,
    steering_state: dict[str, Any] | None = None,
    nss_context: dict[str, Any] | None = None,
    slab_context: dict[str, Any] | None = None,
    max_iters: int = 30,
    *,
    knowledge_context_provider: Callable[[str, str], Awaitable[str]] | None = None,
    ensure_scope_approved: Callable[[], Awaitable[bool]] | None = None,
    offloader=None,
    context_config=None,
    state=None,
    network_recon_agent: Agent | None = None,
    artifact_recon_agent: Agent | None = None,
    category_change_callback: Callable[[str, str, str], Awaitable[None]] | None = None,
    brain_agent: Agent | None = None,
    verification_runner: Callable[[str], Awaitable[dict[str, Any]]] | None = None,
    qa_readonly: bool = False,
    extra_experts: dict[str, Any] | None = None,
    workspace_root: str | None = None,
    tier_scale: float = 1.0,
) -> Agent:
    # ── 端点分档（2026-11-15 一刀切排查）：本地=1.0，云端=4.0 ──
    # 派遣窗口（target_info/focus/objective/差量事实）与报告回灌上限随
    # 分档放大；证据条数类窗口最多 ×2（条数过多稀释注意力，字符扩容为主）。
    report_cap = report_return_limit(tier_scale)

    def _win(base_chars: int) -> int:
        return int(base_chars * max(1.0, tier_scale))

    def _win_count(base_count: int) -> int:
        return int(base_count * max(1.0, min(2.0, tier_scale)))

    steering = steering_state if steering_state is not None else {"pending": None, "processed": False, "queue": []}
    steering.setdefault("queue", [])

    # P5 后台并行派遣（recon/reverse）：同一专家实例并发 reply 不安全
    # （Agent state 无并发保护），按 role 忙碌互斥；不同 role 是不同实例，
    # 天然可并行。后台路径完整保留 begin_attempt/checkpoint/evidence 审计链。
    bg_state: dict[str, Any] = {"ready": [], "running": {}, "busy_roles": set()}
    _BG_LIMIT = 2  # 后台并发专家上限

    async def _apply_runtime_reclassification(
        report: str,
        *,
        source: str,
        evidence_id: str,
    ) -> str:
        """将执行期新证据纳入分类，并在题型改变后刷新下游能力。

        这不是让模型凭印象改标签：仍复用评分、强信号和证据指纹去重规则。
        已授权网络目标一旦取得 HTTP 协议证据，Web 主攻击面优先；附件的
        DEX/ELF 等保留为 secondary，避免再次被辅助材料带偏。
        """
        raw = mission.category_decision or {}
        previous = CategoryDecision(
            primary=str(raw.get("primary") or "unknown"),  # type: ignore[arg-type]
            secondary=list(raw.get("secondary") or []),  # type: ignore[arg-type]
            confidence=float(raw.get("confidence") or 0.0),
            scores=dict(raw.get("scores") or {}),
            evidence=list(raw.get("evidence") or []),
            stage=str(raw.get("stage") or "post_recon"),  # type: ignore[arg-type]
        )
        result = evaluate_reclassification(
            previous,
            [report],
            seen_evidence_fingerprints={
                str(item.get("evidence_fingerprint") or "")
                for item in mission.category_history
            },
        )
        target_kind = str((mission.target_spec or {}).get("kind") or "")
        has_http_evidence = any(signal.category == "web" for signal in result.signals)
        web_guard = bool(mission.authorized and target_kind == "network" and has_http_evidence)
        if web_guard:
            candidate = result.candidate
            secondary = [
                item for item in [candidate.primary, *candidate.secondary]
                if item not in {"web", "unknown"}
            ]
            scores = dict(candidate.scores)
            scores["web"] = max(
                float(scores.get("web", 0.0)),
                max((float(value) for value in scores.values()), default=0.0) + 1.0,
            )
            result.candidate = CategoryDecision(
                primary="web",
                secondary=list(dict.fromkeys(secondary)),
                confidence=1.0,
                scores=scores,
                evidence=[
                    *candidate.evidence,
                    "分类护栏: 已授权网络目标已确认 HTTP/HTTPS，Web 为主攻击面；附件类型仅作辅分类",
                ],
                stage="post_recon",
            )
            result.accepted = previous.primary != "web" or result.candidate != previous
            result.reason = (
                "应用 Web 网络主线护栏：已授权网络目标存在 HTTP/HTTPS 协议证据，"
                "主分类切换为 web；附件文件类型保留为辅分类"
            )

        final = result.candidate if result.accepted else previous
        # O8 瘦身：仅接受的翻盘存完整历史；未接受时存轻量记录（保留证据
        # 指纹供去重，不再嵌 previous/candidate 的完整 scores/evidence）。
        if result.accepted:
            mission.category_history.append({
                "stage": "runtime",
                "source": source,
                "previous": {
                    "primary": previous.primary, "secondary": previous.secondary,
                    "confidence": previous.confidence, "scores": previous.scores,
                    "evidence": previous.evidence, "stage": previous.stage,
                },
                "candidate": {
                    "primary": result.candidate.primary, "secondary": result.candidate.secondary,
                    "confidence": result.candidate.confidence, "scores": result.candidate.scores,
                    "evidence": result.candidate.evidence, "stage": result.candidate.stage,
                },
                "accepted": result.accepted,
                "reason": result.reason,
                "evidence_id": evidence_id,
                "evidence_fingerprint": result.evidence_fingerprint,
                "web_network_guard_applied": web_guard,
                "created_at": datetime.now().isoformat(),
            })
        else:
            mission.category_history.append({
                "stage": "runtime",
                "source": source,
                "primary": previous.primary,
                "accepted": False,
                "evidence_id": evidence_id,
                "evidence_fingerprint": result.evidence_fingerprint,
                "created_at": datetime.now().isoformat(),
            })
        if not result.accepted:
            return ""

        mission.category_decision = {
            "primary": final.primary,
            "secondary": final.secondary,
            "confidence": final.confidence,
            "scores": final.scores,
            "evidence": final.evidence,
            "stage": final.stage,
        }
        mission.record(
            "Orchestrator", "category_runtime_reclassified",
            source=source, previous=previous.primary, current=final.primary,
            evidence_id=evidence_id, reason=result.reason,
        )
        if category_change_callback is not None and previous.primary != final.primary:
            await category_change_callback(previous.primary, final.primary, result.reason)
        store.save(mission)
        return (
            f"\n[题型已切换] {previous.primary} → {final.primary}。{result.reason}"
            if previous.primary != final.primary else ""
        )

    def _check_steering() -> str | None:
        """入口检查 + 中断后检查：消费待处理的用户指令。"""
        if steering.get("cancel_requested"):
            raise asyncio.CancelledError()
        # 新情报统一交由 run_mission 主循环注入成下一轮 Orchestrator 输入。
        # 这里不消费指令，避免子 Agent 被取消时消息只留在工具返回值中而丢失。
        if steering.get("queue") or (
            steering.get("pending") and not steering.get("processed")
        ):
            raise asyncio.CancelledError()
        return None

    async def _recon_impl(
        focus: str = "",
        hypothesis_id: str = "",
        route: str = "auto",
    ) -> str:
        """Recon 派遣执行体（同步/后台共用；审计链全量保留）。

        Args:
            focus: 本轮需要补齐的具体信息或扫描重点。
            hypothesis_id: 本动作要验证的结构化假设 ID；纯探索可留空。
            route: Recon 路由：artifact（本地附件分析）、network（网络侦察）或 auto（由当前能力自动选择）。
        """
        # 入口检查：是否有待处理的用户指令（无需等待子 Agent 取消）
        msg = _check_steering()
        if msg is not None:
            return msg
        # 本地附件分析属于 Recon 能力，即使任务已进入 post_exploitation
        # 也允许回补；远程利用仍由 Attack 的能力闸门控制。
        if mission.phase not in {
            Phase.RECON, Phase.ANALYSIS, Phase.EXPLOITATION, Phase.POST_EXPLOITATION,
            *_IR_PHASES,
        }:
            return f"[拒绝] 当前阶段 {mission.phase.value} 不允许派遣 Recon"
        route = str(route or "auto").strip().lower()
        if route not in {"auto", "artifact", "network"}:
            return "[拒绝] route 只能是 artifact、network 或 auto"
        mode = mission.mission_mode or (
            "authorized_pentest"
            if str((mission.target_spec or {}).get("kind") or "") == "network"
            else "ctf"
        )
        if (
            mission.scope_approval_status == "denied"
            and mode in {"authorized_pentest", "hybrid_taskbook"}
            and (mission.declared_scope or {}).get("targets")
        ):
            mission.record("Orchestrator", "capability_blocked", reason="scope_denied", action="dispatch_recon")
            store.save(mission)
            return "[阻塞] 网络范围审批未通过，已停止 Recon；请重新授权或安全收尾。"
        selected_recon = recon_agent
        if route == "artifact":
            selected_recon = artifact_recon_agent or recon_agent
        elif route == "network":
            if network_recon_agent is None:
                return "[不可用] 当前任务未挂载 NetworkRecon 能力；请改用 artifact 或先补充网络目标。"
            selected_recon = network_recon_agent
        elif network_recon_agent is not None and (
            str((mission.target_spec or {}).get("kind") or "") == "network"
            or any(token in focus.lower() for token in ("网络", "端口", "服务", "http", "dns", "ip"))
        ):
            selected_recon = network_recon_agent
        # 惰性范围审批（5e19dc2a 复盘）：任务启动不再被范围审批阻塞，本地
        # 附件分析先行；首次真正需要网络侦察时才请求人工审批任务书声明的
        # 未预授权目标。批准后授权范围已登记，本轮正常继续；用户显式输入
        # 的目标已在注册表中，此闸门对其直接放行。
        if (
            selected_recon is network_recon_agent
            and mission.scope_approval_status == "pending"
            and ensure_scope_approved is not None
        ):
            if not await ensure_scope_approved():
                mission.record(
                    "Orchestrator", "capability_blocked",
                    reason="scope_denied", action="dispatch_recon",
                )
                store.save(mission)
                return "[阻塞] 网络范围审批未通过，已停止 Recon；请继续本地分析或安全收尾。"
        attempt = mission.begin_attempt(
            "recon",
            selected_recon.name,
            mission.target,
            {"focus": focus, "hypothesis_id": hypothesis_id, "route": route, "agent": selected_recon.name},
        )
        # post_exploitation 中的本地补侦不回退任务阶段，避免完成 Recon 后
        # 远程 Attack 因阶段变成 RECON 而被错误拒绝。
        if mission.phase != Phase.RECON and mission.phase != Phase.POST_EXPLOITATION:
            mission.transition(Phase.RECON, f"需要补充侦察: {focus}")
        mission.record("Orchestrator", "dispatch_recon", focus=focus, route=route, selected_agent=selected_recon.name)
        store.checkpoint(mission, "recon_dispatch_before")
        try:
            report = await run_expert_reply_with_continuation(
                selected_recon,
                UserMsg(
                    name="Orchestrator",
                    content=(
                        f"授权目标：{mission.target}\n本轮重点：{focus[:_win(2000)]}\n"
                        + (f"已登记资产（{len(mission.assets)} 项，自动登记；"
                           "auto_scope_expand 开启时私网新主机自动入授权范围）："
                           + "; ".join(
                               f"{item.host}" + (f":{item.port}" if item.port else "")
                               for item in mission.assets[:10]
                           ) + ("…" if len(mission.assets) > 10 else "") + "\n"
                           if mission.assets else "")
                        + "收集到足够证据后立即输出最终报告，禁止继续调用工具。"
                    ),
                ),
                prefix="[Recon] ",
                on_event=event_callback,
                label="Recon",
            )
        except AgentMaxIterationsError as exc:
            mission.finish_attempt(attempt, "failure", str(exc), information_gain="none")
            mission.record("Orchestrator", "recon_max_iters_exceeded", error=str(exc))
            store.save(mission)
            return (
                f"[Recon 超迭代] {exc}。"
                f"请缩小本轮 focus 范围重新调度，或改用其他路径。"
            )
        except asyncio.CancelledError:
            # 不在此处消费 steering：统一由主循环捕获 CancelledError 后注入，
            # 避免指令被消费但 Orchestrator reply 又被取消导致指令丢失。
            mission.finish_attempt(
                attempt, "interrupted", "Recon 被用户指令或停止请求中断",
            )
            store.checkpoint(mission, "recon_interrupted")
            raise
        if not report:
            # 补轮与上下文恢复仍为空：不登记伪证据、不推进阶段，
            # 收敛本轮 attempt 并把重试决策交还主循环。
            mission.finish_attempt(
                attempt,
                "failure",
                "Recon 未返回文本结果（补轮与恢复机制均无可用输出）",
                information_gain="none",
            )
            mission.record("Orchestrator", "recon_no_text_result")
            store.save(mission)
            return (
                "[Recon 空结果] 专家本轮未返回任何文本（含补轮）。"
                "本轮未登记证据，已完成的工具产物全部保留；"
                "请直接重新调度一次并收窄 focus，或改用其他路径推进。"
            )
        before_evidence = len(mission.evidence_records)
        evidence = mission.add_evidence(
            selected_recon.name,
            "recon_report",
            report,
            category=str((mission.category_decision or {}).get("primary") or ""),
            confidence=float((mission.category_decision or {}).get("confidence") or 0.0),
        )
        fact_count = len(mission.facts)
        for signal in extract_recon_signals([report]):
            mission.add_fact(
                signal.content,
                selected_recon.name,
                [evidence.id],
                category=signal.category,
                confidence=signal.confidence,
            )
        # 资产台账：测绘/侦察发现确定性入表（(host, port) 去重），并按
        # auto_scope_expand 开关自动扩容授权范围（网段内 IP 本就可测）
        for asset in extract_assets([report]):
            mission.add_asset(
                asset["host"], asset.get("port"), asset.get("service", ""),
                source=selected_recon.name, evidence_ids=[evidence.id],
                confidence=0.9,
            )
            if _auto_expand_scope_for_asset(
                mission, scope_registry, asset["host"],
                evidence_note=f"evidence={evidence.id}",
            ):
                store.save(mission)
        mission.add_finding("Recon", report)
        _register_endpoints(
            mission, report, source=selected_recon.name, evidence_id=evidence.id,
        )
        mission.finish_attempt(
            attempt,
            "success",
            report,
            [evidence.id],
            "medium" if len(mission.facts) > fact_count else (
                "low" if len(mission.evidence_records) > before_evidence else "none"
            ),
        )
        mission.transition(Phase.ANALYSIS, "收到新的侦察证据")
        store.checkpoint(mission, "recon_report_received")
        category_note = await _apply_runtime_reclassification(
            report,
            source=selected_recon.name,
            evidence_id=evidence.id,
        )
        return f"[Recon 侦察报告]\n{_bounded_report(report, limit=report_cap)}{category_note}"

    # P2 差量注入游标：记录上次 Attack 派遣时的 facts 水位，专家 UserMsg
    # 只自动拼接新增 Facts，避免每次重灌全量证据推高专家压缩频率。
    attack_fact_mark = 0
    # 专家上下文刚被重置的标记：下次派遣附带全量任务档案（补齐专家记忆）。
    attack_context_reset = False

    async def dispatch_attack_impl(
        target_info: str,
        objective: str = "漏洞分析",
        service: str = "",
        cve: str = "",
        hypothesis_id: str = "",
    ) -> str:
        """派遣 Attack 分析或验证当前授权目标。（内部执行体，由 dispatch_attack 兜底包装）

        Args:
            target_info: 本轮新增的关键证据（服务/版本/端口/响应片段）。
                只需填写自上次 Attack 派遣以来新增或变化的部分，禁止重复
                粘贴历史证据——历史 Facts 会由系统自动拼接给专家。
            objective: 本轮目标，如漏洞分析、漏洞验证、获取初始访问或寻找 Flag。
            service: 侦察已确认的服务名（如 "Apache 2.4.49"），供长期记忆登记；未知留空。
            cve: 已确认的 CVE 编号（如 "CVE-2021-41773"），未确认不得填写。
            hypothesis_id: 本动作要验证的结构化假设 ID。
        """
        nonlocal attack_fact_mark
        nonlocal attack_context_reset
        msg = _check_steering()
        if msg is not None:
            return msg
        if mission.phase not in {
            Phase.ANALYSIS, Phase.EXPLOITATION, Phase.POST_EXPLOITATION, *_IR_PHASES,
        }:
            if mission.phase == Phase.RECON and "recon" in bg_state["busy_roles"]:
                return (
                    "[拒绝] 后台侦察仍在执行（任务处于 RECON 阶段），Attack 需等待"
                    "侦察完成。请先调用 check_experts(wait=true) 收取侦察报告——"
                    "收取后阶段将推进到 ANALYSIS，即可正常派遣 Attack；等待期间可"
                    "推进逆向分析、计划维护或只读查验。"
                )
            return f"[拒绝] 当前阶段 {mission.phase.value} 不允许派遣 Attack"
        mode = mission.mission_mode or (
            "authorized_pentest"
            if str((mission.target_spec or {}).get("kind") or "") == "network"
            else "ctf"
        )
        if mode in {"authorized_pentest", "hybrid_taskbook"}:
            declared = list((mission.declared_scope or {}).get("targets") or [])
            scope_missing = bool(declared) and not any(
                scope_registry and scope_registry.is_target_allowed(str(normalized))
                for normalized in declared
            )
            # 惰性范围审批：目标未入授权范围且状态仍 pending 时，先发起人工
            # 审批而不是直接阻塞；批准后目标入范围，本轮 Attack 正常继续。
            if (
                scope_missing
                and mission.scope_approval_status == "pending"
                and ensure_scope_approved is not None
                and await ensure_scope_approved()
            ):
                scope_missing = False
            if scope_missing:
                if mission.scope_approval_status not in {"denied", "unavailable"}:
                    mission.scope_approval_status = "pending"
                mission.record("Orchestrator", "capability_blocked", reason="scope_missing", targets=declared)
                store.save(mission)
                return "[阻塞] 当前任务的网络目标尚未进入有效授权范围，请先完成范围审批。"
        # P3 去重（v0.3.0 升级为动作指纹）：工具名+目标+规范化参数+目标
        # 描述+证据版本，防止只改写 objective 措辞绕过；相同动作+相同
        # 错误达到阈值自动熔断。
        evidence_version = len(mission.findings) + len(mission.attack_chain)
        fingerprint = compute_action_fingerprint(
            "dispatch_attack", mission.target,
            {"target_info": target_info, "objective": objective, "service": service, "cve": cve,
             "hypothesis_id": hypothesis_id},
            objective, evidence_version,
        )
        if should_meltdown(mission.retry_counters, fingerprint):
            mission.record(
                "Orchestrator",
                "attack_meltdown",
                objective=objective,
                fingerprint=fingerprint,
                retries=mission.retry_counters.get(fingerprint, 0),
            )
            marked = mark_plan_item_blocked(
                mission, fingerprint, f"相同动作+相同错误已执行 {mission.retry_counters.get(fingerprint, 0)} 次，自动熔断",
            )
            store.save(mission)
            blocked_note = f"（已熔断计划项 {marked}）" if marked else ""
            return (
                f"[熔断] 该 Attack 动作（指纹 {fingerprint[:12]}…）已连续失败达到阈值，"
                f"禁止通过改写措辞重试。请补充侦察收集新证据后再调度。{blocked_note}"
            )
        # 与最近一次执行的动作指纹完全相同且无新证据 → 拒绝（无意义重放）
        if mission.last_action_fingerprint == fingerprint and evidence_version == len(mission.attack_chain):
            mission.record(
                "Orchestrator",
                "attack_duplicate_rejected",
                objective=objective,
                fingerprint=fingerprint,
            )
            store.save(mission)
            return (
                "[拒绝] 该 Attack 动作与最近一次完全相同（指纹一致）且无新证据。"
                "请基于最新侦察/攻击结果调整 target_info 或 objective，"
                "或先补充侦察收集新证据后再调度。"
            )
        lower = objective.lower()
        exploitation = any(
            word in lower or word in objective
            for word in _EXPLOITATION_KEYWORDS
        )
        # 兜底拦截：攻击类动作必须先获得人工批准，
        # 即使 LLM 跳过 request_exploitation_approval 也无法直接进入攻击阶段
        if exploitation and not mission.exploitation_approved:
            return (
                "[拒绝] 该动作将进入攻击阶段（EXPLOITATION），但尚未获得人工批准。"
                "请先调用 request_exploitation_approval 说明行动计划与依据，等待人工批准。"
            )
        attempt = mission.begin_attempt(
            "attack",
            attack_agent.name,
            mission.target,
            {
                "target_info": target_info,
                "objective": objective,
                "service": service,
                "cve": cve,
                "hypothesis_id": hypothesis_id,
            },
        )
        if mission.mission_mode == "incident_response":
            # IR 阶段推进：研判→遏制→根除→恢复，按判词就近推进（转移表
            # 保证合法性：新阶段不在合法目标集时 transition 抛错，逐级尝试）
            combined = f"{lower} {objective}"
            targets: list[tuple[Phase, str]] = []
            if any(w in combined for w in _IR_CONTAINMENT_TRIGGERS):
                targets.append((Phase.IR_CONTAINMENT, "进入遏制评估"))
            if any(w in combined for w in _IR_ERADICATION_TRIGGERS):
                targets.append((Phase.IR_ERADICATION, "进入根除验证"))
            if any(w in combined for w in _IR_RECOVERY_TRIGGERS):
                targets.append((Phase.IR_RECOVERY, "进入恢复确认"))
            for target_phase, label in targets:
                if target_phase in _ALLOWED_TRANSITIONS.get(mission.phase, set()):
                    mission.transition(target_phase, f"{label}: {objective}")
                    break
        else:
            if exploitation and mission.phase == Phase.ANALYSIS:
                mission.transition(Phase.EXPLOITATION, f"开始执行: {objective}")
            if any(word in lower or word in objective for word in _POST_EXPLOITATION_TRIGGERS):
                if mission.phase == Phase.EXPLOITATION:
                    mission.transition(Phase.POST_EXPLOITATION, f"开始执行: {objective}")
        mission.record("Orchestrator", "dispatch_attack", objective=objective)
        store.checkpoint(mission, "attack_dispatch_before")
        store.save(mission)
        attack_knowledge = ""
        if knowledge_context_provider is not None:
            try:
                attack_knowledge = await knowledge_context_provider(
                    "Attack",
                    f"本轮目标：{objective[:700]}；服务：{service[:300]}；CVE：{cve[:80]}",
                )
            except UnicodeDecodeError as exc:
                mission.finish_attempt(attempt, "failure", f"QueryMemory 后端损坏: {exc}")
                mission.record("Orchestrator", "memory_backend_error", error=str(exc))
                store.save(mission)
                return f"[QueryMemory 后端错误] {exc}。不削弱当前 Hypothesis，请改用无记忆上下文重试。"
            except KeyError as exc:
                mission.finish_attempt(attempt, "failure", f"知识上下文协议字段缺失: {exc}")
                mission.record("Orchestrator", "knowledge_protocol_error", missing_field=str(exc))
                store.save(mission)
                return f"[协议错误] 知识上下文缺少字段 {exc}，未执行 Attack。"
        knowledge_section = (
            "\n\nKnowledge Context（本地知识库参考，不是当前目标事实/证据）：\n"
            f"{attack_knowledge}\n"
            "必须用真实目标信息核验，不能把该参考直接写成已验证结论。"
            if attack_knowledge else ""
        )
        # 差量证据：自上次 Attack 派遣以来的新增 Facts（有界，最近 5 条）。
        # 两种情况改附全量档案（最近 12 条），避免专家失忆：
        # 1. 压缩自愈刚重置过专家上下文（attack_context_reset）；
        # 2. 专家尚未物化——首次派遣或题型切换 reset() 重建（LazyAgent.loaded
        #    在物化前为 False；重建的新 Agent 上下文为空，对全部历史事实零记忆，
        #    而翻盘场景恰是最需要历史证据的时刻）。
        fresh_agent = not getattr(attack_agent, "loaded", True)
        context_was_reset = attack_context_reset or fresh_agent
        attack_context_reset = False
        if fresh_agent and mission.facts:
            mission.record(
                "Orchestrator", "attack_fresh_agent_archive",
                facts_count=len(mission.facts),
            )
        delta_facts = (
            mission.facts[-12:] if context_was_reset
            else mission.facts[attack_fact_mark:]
        )
        attack_fact_mark = len(mission.facts)
        delta_section = ""
        if delta_facts:
            fact_limit = _win(600 if context_was_reset else 400)
            fact_cap = _win_count(12 if context_was_reset else 5)
            archive_note = (
                "任务档案（专家上下文刚重置，以下为全部关键事实）"
                if context_was_reset else
                "自上次 Attack 派遣以来的新增 Facts（最近 5 条，完整历史"
                "已在你此前的会话上下文中）"
            )
            shown = delta_facts[-fact_cap:]
            delta_lines = "\n".join(
                f"- {str(getattr(fact, 'content', fact))[:fact_limit]}"
                for fact in shown
            )
            delta_section = (
                f"\n\n{archive_note}）：\n" + delta_lines
            )
        asset_note = ""
        if mission.assets:
            asset_lines = "; ".join(
                f"{item.host}" + (f":{item.port}" if item.port else "")
                for item in mission.assets[:15]
            )
            asset_note = (
                f"\n本轮资产范围（多资产任务：objective 中指明本轮资产，"
                f"报告按资产分节）：{asset_lines}"
                + ("…等" if len(mission.assets) > 15 else ""))
        # NSSCTF Arena：注入已判错候选排除集（归一化键），防止专家换思路后
        # 重复推导同一死路（2026-11-15 压测 attempt#13561 对正确内容连续
        # 6 次换壳提交复盘）。上限最近 20 条、每条截断 64 字符。
        rejected_note = ""
        if mission.nss_rejected_keys:
            rejected_lines = "\n".join(
                f"- {str(key)[:64]}"
                for key in mission.nss_rejected_keys[-20:]
            )
            rejected_note = (
                "\n\n【已判错候选（归一化键，禁止再次提交其任何变体）】\n"
                f"{rejected_lines}"
            )
        try:
            report = await run_expert_reply_with_continuation(
                attack_agent,
                UserMsg(
                    name="Orchestrator",
                    content=(
                        f"授权目标：{mission.target}{asset_note}\n本轮目标：{objective[:_win(1500)]}\n\n"
                        f"本轮新增关键证据（调用方筛选，勿重复历史）：\n{target_info[:_win(2000)]}\n"
                        f"{delta_section}"
                        f"{knowledge_section}"
                        f"{rejected_note}\n\n"
                        "完成分析/验证后立即输出最终报告，禁止继续调用工具。"
                    ),
                ),
                prefix="[Attack] ",
                on_event=event_callback,
                label="Attack",
            )
            if report.strip().strip("\"'") == "task_overview":
                mission.finish_attempt(attempt, "failure", "Attack 响应缺少结构化 task_overview")
                mission.record("Orchestrator", "attack_protocol_error", missing_field="task_overview")
                store.save(mission)
                return "[Attack 协议错误] 响应仅返回 task_overview，专家本轮不可用；不削弱当前 Hypothesis。"
        except AgentMaxIterationsError as exc:
            # 超迭代：写入失败步骤（保审计 + 供 P3 去重），返回明确结果
            mission.add_attack_step(objective, f"[Attack 超迭代] {exc}，本轮未产出有效结果")
            mission.finish_attempt(attempt, "failure", str(exc), information_gain="none")
            store.save(mission)
            return (
                f"[Attack 超迭代] {exc}。"
                f"请基于已有证据调整 objective 或补充侦察，避免重复调度。"
            )
        except KeyError as exc:
            field = str(exc).strip().strip("'")
            if field in COMPRESSION_SUMMARY_FIELDS:
                # 上下文压缩的结构化摘要缺字段（本地小模型常见）：清空专家
                # 上下文自愈，下一轮派遣从干净状态+全量档案开始，避免
                # "压缩失败→协议错误→重试更大上下文"死循环（61aebfeb 复盘）。
                reset_ok = reset_expert_context(attack_agent)
                attack_context_reset = True
                mission.finish_attempt(
                    attempt, "failure",
                    f"专家上下文压缩失败（摘要缺字段 {field}），已重置专家上下文",
                )
                mission.record(
                    "Orchestrator", "expert_context_reset",
                    expert=attack_agent.name, missing_field=field, reset=reset_ok,
                )
                store.save(mission)
                return (
                    f"[Attack 上下文重置] 专家上下文压缩失败（摘要缺字段 {field}），"
                    "已清空其历史上下文自愈；请用相同 objective 重新调度一次，"
                    "系统将附带完整任务档案。不削弱当前 Hypothesis。"
                )
            mission.finish_attempt(attempt, "failure", f"Attack 响应协议字段缺失: {exc}")
            mission.record("Orchestrator", "attack_protocol_error", missing_field=str(exc))
            store.save(mission)
            return f"[Attack 协议错误] 缺少响应字段 {exc}，专家本轮不可用；不削弱当前 Hypothesis。"
        except asyncio.CancelledError:
            # 不在此处消费 steering：统一由主循环捕获 CancelledError 后注入。
            mission.finish_attempt(
                attempt, "interrupted", "Attack 被用户指令或停止请求中断",
            )
            store.checkpoint(mission, "attack_interrupted")
            raise
        if not report:
            # 补轮与上下文恢复仍为空：不登记伪证据、不产生攻击步骤。
            mission.finish_attempt(
                attempt,
                "failure",
                "Attack 未返回文本结果（补轮与恢复机制均无可用输出）",
                information_gain="none",
            )
            mission.record("Orchestrator", "attack_no_text_result")
            store.save(mission)
            return (
                "[Attack 空结果] 专家本轮未返回任何文本（含补轮）。"
                "本轮未登记证据；请直接重新调度一次并强调最终消息必须输出"
                "完整中文报告，或基于已有证据改用其他路径。"
            )
        before_evidence = len(mission.evidence_records)
        evidence = mission.add_evidence(
            attack_agent.name,
            "attack_report",
            report,
            category=str((mission.category_decision or {}).get("primary") or ""),
            confidence=0.8,
        )
        # 等保测评：提取测评单元判定行（…符合/部分符合/不符合）为 verdict 事实
        if mission.mission_mode == "mlps":
            for verdict in extract_verdicts(report):
                mission.add_fact(
                    verdict["content"], attack_agent.name, [evidence.id],
                    category="verdict", confidence=0.85,
                )
        # 应急响应：从报告确定性提取 IOC（外部 IP/域名/哈希）为独立事实
        if mission.mission_mode == "incident_response":
            iocs = extract_iocs(report)
            for ioc in iocs[:10]:
                mission.add_fact(
                    f"IOC[{ioc['type']}]: {ioc['value']}",
                    attack_agent.name, [evidence.id],
                    category="ioc", confidence=0.75,
                )
                # 双轨范围：攻击者 IP 只登记为观测对象（供处置引用），
                # 绝不并入授权出网集合——主动扫描攻击者基础设施仍被拦住。
                if scope_registry is not None and ioc.get("type") == "ip":
                    note = scope_registry.register_observer(
                        ioc["value"],
                        role="attacker-infra",
                        evidence=f"IR IOC 抽取: {ioc['value']}",
                        source=attack_agent.name,
                    )
                    # 持久化元数据：registry 只活到进程结束，mission.observers
                    # 才能让重启后的处置引用与 UI 看到角色/证据/首末次时间。
                    mission.add_observer(
                        ioc["value"],
                        role="attacker-infra",
                        evidence=f"IR IOC 抽取: {ioc['value']}",
                        source=attack_agent.name,
                    )
                    if note.startswith("[登记]"):
                        mission.record(
                            "Orchestrator", "attacker_infra_registered",
                            ip=ioc["value"], role="attacker-infra",
                        )
            if iocs:
                mission.record("Orchestrator", "iocs_extracted",
                               count=len(iocs[:10]))
        # 验证闭环：报告携带 ```verify``` PoC 块时登记待重放验证
        verify_block = extract_verify_block(report)
        if verify_block is not None and evidence.verification is None:
            evidence.verification = verify_block
            mission.record("Orchestrator", "finding_poc_registered", **{
                "evidence_id": evidence.id,
                "expected_fingerprint": verify_block["expected_fingerprint"],
            })
        fact_ids_before = len(mission.facts)
        flag_match = re.search(r"(?:[A-Za-z0-9_]+)?flag\{[^{}\r\n]+\}|[A-Za-z0-9_]+\{[^{}\r\n]+\}", report, re.IGNORECASE)
        if flag_match:
            mission.add_fact(
                f"Attack 报告中发现待验证 Flag/关键凭据候选：{flag_match.group(0)}",
                attack_agent.name,
                [evidence.id],
                category=str((mission.category_decision or {}).get("primary") or ""),
                confidence=0.85,
            )
        _register_endpoints(
            mission, report, source=attack_agent.name, evidence_id=evidence.id,
        )
        mission.add_attack_step(objective, report, service, cve)
        mission.finish_attempt(
            attempt,
            "success",
            report,
            [evidence.id],
            "high" if len(mission.facts) > fact_ids_before else (
                "low" if len(mission.evidence_records) > before_evidence else "none"
            ),
        )
        # 循环收敛：记录指纹与错误类型计数（确定性错误按类型累计；
        # 无确定性错误或结果含成功信号时不再累加，避免误熔断）
        mission.last_action_fingerprint = fingerprint
        err = error_type(report)
        if err is not None and "成功" not in report and "flag{" not in report.lower():
            mission.retry_counters[fingerprint] = (
                mission.retry_counters.get(fingerprint, 0) + 1
            )
            mission.record(
                "Orchestrator", "attack_error_counted",
                error_type=err, fingerprint=fingerprint,
                retries=mission.retry_counters[fingerprint],
            )
        store.checkpoint(mission, "attack_report_received")
        category_note = await _apply_runtime_reclassification(
            report,
            source=attack_agent.name,
            evidence_id=evidence.id,
        )
        return f"[Attack 报告]\n{_bounded_report(report, limit=report_cap)}{category_note}"

    def _converge_running_attempt(action_type: str, exc: Exception) -> None:
        """兜底收敛：把该动作类型最新的 running attempt 标记为失败。

        未预期异常若逃出执行体，attempt 会永远停留 running 态，后续同签名
        动作将被 Action Dedup 的 already_running 阻断（498e11b4 复盘）。
        """
        for rec in reversed(mission.attempts):
            if rec.action_type == action_type and rec.status == "running":
                mission.finish_attempt(rec, "failure", f"内部错误：{exc}")
                break
        store.save(mission)

    async def _recon_core(focus: str, hypothesis_id: str, route: str) -> str:
        """_recon_impl 的兜底包装：未预期异常收敛 attempt 并返回可读错误。"""
        try:
            return await _recon_impl(
                focus=focus, hypothesis_id=hypothesis_id, route=route,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - 未预期异常不得让 attempt 卡 running 态
            mission.record("Orchestrator", "recon_internal_error", error=str(exc)[:300])
            _converge_running_attempt("recon", exc)
            return f"[Recon 内部错误] {exc}。attempt 已收敛，请修正参数后重试或改用其他路径。"

    async def dispatch_attack(
        target_info: str,
        objective: str = "漏洞分析",
        service: str = "",
        cve: str = "",
        hypothesis_id: str = "",
    ) -> str:
        """派遣 Attack 分析或验证当前授权目标。（dispatch_attack_impl 的兜底包装）

        Args:
            target_info: 本轮新增的关键证据（服务/版本/端口/响应片段）。
                只需填写自上次 Attack 派遣以来新增或变化的部分，禁止重复
                粘贴历史证据——历史 Facts 会由系统自动拼接给专家。
            objective: 本轮目标，如漏洞分析、漏洞验证、获取初始访问或寻找 Flag。
            service: 侦察已确认的服务名（如 "Apache 2.4.49"），供长期记忆登记；未知留空。
            cve: 已确认的 CVE 编号（如 "CVE-2021-41773"），未确认不得填写。
            hypothesis_id: 本动作要验证的结构化假设 ID。
        """
        try:
            return await dispatch_attack_impl(
                target_info=target_info, objective=objective, service=service,
                cve=cve, hypothesis_id=hypothesis_id,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - 未预期异常不得让 attempt 卡 running 态
            mission.record("Orchestrator", "attack_internal_error", error=str(exc)[:300])
            _converge_running_attempt("attack", exc)
            return f"[Attack 内部错误] {exc}。attempt 已收敛，请修正参数后重试或改用其他路径。"

    async def _reverse_core(binary_path: str, objective: str, hypothesis_id: str) -> str:
        """_reverse_impl 的兜底包装：未预期异常收敛 attempt 并返回可读错误。"""
        try:
            return await _reverse_impl(binary_path, objective, hypothesis_id)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - 未预期异常不得让 attempt 卡 running 态
            mission.record("Orchestrator", "reverse_internal_error", error=str(exc)[:300])
            _converge_running_attempt("reverse", exc)
            return f"[Reserve 内部错误] {exc}。attempt 已收敛，请修正参数后重试或改用其他路径。"

    async def _reverse_impl(
        binary_path: str,
        objective: str = "二进制逆向分析",
        hypothesis_id: str = "",
    ) -> str:
        """Reserve 派遣执行体（同步/后台共用；审计链全量保留）。

        Args:
            binary_path: 待分析二进制文件的绝对路径（如 /WorkDir/uploads/target.exe）。
            objective: 本轮分析目标，如反编译提取算法、寻找 Flag、分析恶意行为。
            hypothesis_id: 本动作要验证的结构化假设 ID。
        """
        msg = _check_steering()
        if msg is not None:
            return msg
        if mission.phase not in {
            Phase.ANALYSIS, Phase.EXPLOITATION, Phase.POST_EXPLOITATION, *_IR_PHASES,
        }:
            return f"[拒绝] 当前阶段 {mission.phase.value} 不允许派遣 Reserve"
        lower = objective.lower()
        attempt = mission.begin_attempt(
            "reverse",
            reserve_agent.name,
            mission.target,
            {"binary_path": binary_path, "objective": objective,
             "hypothesis_id": hypothesis_id},
        )
        if any(word in lower or word in objective for word in ("exploit", "利用", "patch")):
            if mission.phase == Phase.ANALYSIS:
                mission.transition(Phase.EXPLOITATION, f"逆向进入利用阶段: {objective}")
        mission.record("Orchestrator", "dispatch_reverse", binary_path=binary_path, objective=objective)
        store.save(mission)
        try:
            report = await run_expert_reply_with_continuation(
                reserve_agent,
                UserMsg(
                    name="Orchestrator",
                    content=(
                        f"授权目标：{mission.target}\n"
                        f"二进制文件：{binary_path}\n"
                        f"本轮目标：{objective[:_win(1500)]}\n\n"
                        "先调用 ida_open_binary 打开文件并保存 database 会话 ID，"
                        "禁止手动启动 idat 或直接调用 idb_open；需要动态验证时使用 "
                        "gdb_create_session，结束后关闭 GDB 会话。\n"
                        "若 MCP 工具报 Session not found，说明上一会话已关闭，"
                        "直接重新调用 ida_open_binary 即可获取新会话继续分析，"
                        "不要反复用旧会话 ID 重试。\n"
                        "分析完成后立即输出最终报告，禁止继续调用工具。"
                    ),
                ),
                prefix="[Reserve] ",
                on_event=event_callback,
                label="Reserve",
            )
        except AgentMaxIterationsError as exc:
            mission.finish_attempt(attempt, "failure", str(exc), information_gain="none")
            mission.record("Orchestrator", "reverse_max_iters_exceeded", error=str(exc))
            store.save(mission)
            return (
                f"[Reserve 超迭代] {exc}。"
                f"请缩小分析目标后重新调度，或改用其他路径。"
            )
        except asyncio.CancelledError:
            mission.finish_attempt(
                attempt, "interrupted", "Reserve 被用户指令或停止请求中断",
            )
            store.checkpoint(mission, "reverse_interrupted")
            raise
        if not report:
            # c5ca9b2b 复盘："[Reserve] 未返回文本结果" 曾作为伪证据入库并
            # 消耗一轮 attempt；现在转为失败收敛 + 明确续推指引。
            mission.finish_attempt(
                attempt,
                "failure",
                "Reserve 未返回文本结果（补轮与恢复机制均无可用输出）",
                information_gain="none",
            )
            mission.record("Orchestrator", "reverse_no_text_result")
            store.save(mission)
            return (
                "[Reserve 空结果] 专家本轮未返回任何文本（含补轮）。"
                "本轮未登记证据，已打开的 IDA/GDB 会话与工具产物全部保留；"
                "请直接重新调度一次并收窄 objective（可提示专家从既有会话继续），"
                "若连续两轮均为空结果，视为该能力暂时不可用，改用其他路径推进。"
            )
        before_evidence = len(mission.evidence_records)
        evidence = mission.add_evidence(
            reserve_agent.name,
            "reverse_report",
            report,
            artifact=binary_path,
            category=str((mission.category_decision or {}).get("primary") or ""),
            confidence=0.85,
        )
        fact_count = len(mission.facts)
        for signal in extract_recon_signals([report]):
            mission.add_fact(
                signal.content,
                reserve_agent.name,
                [evidence.id],
                category=signal.category,
                confidence=signal.confidence,
            )
        mission.add_finding("Reserve", report)
        mission.finish_attempt(
            attempt,
            "success",
            report,
            [evidence.id],
            "medium" if len(mission.facts) > fact_count else (
                "low" if len(mission.evidence_records) > before_evidence else "none"
            ),
        )
        store.save(mission)
        return f"[Reserve 逆向报告]\n{_bounded_report(report, limit=report_cap)}"

    # ── P5 后台派遣封装与收取（机制移植自 fast 模式 Captain，已验证语义） ──
    def _note_bg_report(role: str, objective: str, result_text: str) -> None:
        text = str(result_text or "")
        trimmed = text[:report_cap] + (
            "\n…（结果已截断；完整内容与证据链已按原顺序登记）"
            if len(text) > report_cap else ""
        )
        bg_state["ready"].append({
            "role": role, "objective": str(objective)[:200], "report": trimmed,
        })

    async def _bg_worker(handle: str, role: str, objective: str, coro) -> None:
        try:
            result = await coro
            _note_bg_report(role, objective, result or "（后台派遣未返回结果）")
        except asyncio.CancelledError:
            mission.record(
                "Orchestrator", "dispatch_background_cancelled",
                role=role, handle=handle,
            )
            store.save(mission)
            raise
        except Exception as exc:  # noqa: BLE001 - 后台失败也必须可收取
            mission.record(
                "Orchestrator", "dispatch_background_failed",
                role=role, handle=handle, error=str(exc)[:300],
            )
            store.save(mission)
            _note_bg_report(role, objective, f"[后台执行失败] {exc}")
        finally:
            bg_state["busy_roles"].discard(role)
            bg_state["running"].pop(handle, None)

    def _spawn_background(role: str, objective: str, factory) -> str:
        """转入后台执行：忙碌互斥 + 并发上限，检查通过后才创建协程。"""
        if role in bg_state["busy_roles"]:
            return (
                f"[拒绝] {role} 专家正在执行任务（同一专家不能并行处理两个任务）。"
                "请调用 check_experts(wait=true) 等待其完成，或改派其它角色。"
            )
        if len(bg_state["running"]) >= _BG_LIMIT:
            return (
                f"[拒绝] 后台专家已达并发上限（{_BG_LIMIT}）。"
                "请先调用 check_experts 收取已完成报告，或等待运行中的任务结束。"
            )
        handle = f"{role}#{len(bg_state['running']) + len(bg_state['ready']) + 1}"
        # 同步占位：防止同一批工具调用里紧随的第二次派发绕过忙碌检查
        bg_state["busy_roles"].add(role)
        task = asyncio.create_task(
            _bg_worker(handle, role, objective, factory()),
            name=f"orch-expert:{handle}",
        )
        bg_state["running"][handle] = {
            "role": role, "objective": str(objective)[:200], "task": task,
        }
        if role == "recon":
            followup = (
                "等待期间可推进逆向分析、计划维护或只读查验；注意 Attack 受阶段"
                "闸门限制——侦察报告经 check_experts(wait=true) 收取、阶段推进到"
                " ANALYSIS 后才能派遣 Attack。"
            )
        else:
            followup = "等待期间可继续推进互不依赖的其他工作（如侦察或攻击）。"
        return (
            f"[后台执行中] {handle}（{role}）。{followup}"
            "完成后用 check_experts(wait=true) 等待并收取报告。"
        )

    async def dispatch_recon(
        focus: str = "",
        hypothesis_id: str = "",
        route: str = "auto",
        background: bool = False,
    ) -> str:
        """派遣 Recon 对本次授权目标进行信息收集。

        Args:
            focus: 本轮需要补齐的具体信息或扫描重点。
            hypothesis_id: 本动作要验证的结构化假设 ID；纯探索可留空。
            route: Recon 路由：artifact（本地附件分析）、network（网络侦察）或 auto（由当前能力自动选择）。
            background: True 时转入后台立即返回句柄（可与逆向/攻击等其他角色
                并行推进）；完成后经 check_experts 收取报告。同一时刻同一角色
                只能有一个任务。多假设并行补侦时优先用后台模式。
        """
        if background:
            mission.record(
                "Orchestrator", "dispatch_background",
                role="recon", focus=str(focus)[:300], route=str(route or "auto"),
            )
            store.save(mission)
            return _spawn_background(
                "recon", focus,
                lambda: _recon_core(focus=focus, hypothesis_id=hypothesis_id, route=route),
            )
        return await _recon_core(focus=focus, hypothesis_id=hypothesis_id, route=route)

    async def dispatch_reverse(
        binary_path: str,
        objective: str = "二进制逆向分析",
        hypothesis_id: str = "",
        background: bool = False,
    ) -> str:
        """派遣 Reserve 对指定二进制文件执行逆向分析。

        Args:
            binary_path: 待分析二进制文件的绝对路径（如 /WorkDir/uploads/target.exe）。
            objective: 本轮分析目标，如反编译提取算法、寻找 Flag、分析恶意行为。
            hypothesis_id: 本动作要验证的结构化假设 ID。
            background: True 时转入后台立即返回句柄（可与侦察/攻击等其他角色
                并行推进）；完成后经 check_experts 收取报告。逆向分析通常耗时
                较长，与网络侧工作互不依赖时优先用后台模式。
        """
        if background:
            mission.record(
                "Orchestrator", "dispatch_background",
                role="reverse", objective=str(objective)[:300],
            )
            store.save(mission)
            return _spawn_background(
                "reverse", objective,
                lambda: _reverse_core(binary_path, objective, hypothesis_id),
            )
        return await _reverse_core(binary_path, objective, hypothesis_id)

    async def check_experts(wait: bool = False, timeout: int = 240) -> str:
        """收取后台派遣专家（recon/reverse）的报告。

        Args:
            wait: True 时等待至少一份报告完成（有界超时）再返回。
            timeout: 等待上限秒数（10~600）。
        """
        if wait and not bg_state["ready"]:
            running = [entry["task"] for entry in bg_state["running"].values()
                       if not entry["task"].done()]
            if running:
                bounded = max(10, min(int(timeout), 600))
                await asyncio.wait(
                    running, timeout=bounded, return_when=asyncio.FIRST_COMPLETED,
                )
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
            return (
                "当前没有后台派遣的专家"
                "（用 dispatch_recon/dispatch_reverse 的 background=true 派出）。"
            )
        parts = [f"已收取 {len(ready)} 份报告："]
        # 多份报告一次收取时按份数动态切片：框架层 tool_result_limit=2400
        # est-token（≈3200 汉字）约束的是整个工具结果——单份 3000 已贴近，
        # 两份以上若不切片必然再次触发框架截断+offload（498e11b4 复盘同款）。
        per_limit = 3000 if len(ready) == 1 else max(600, 2800 // len(ready))
        for item in ready:
            body = str(item["report"])
            if len(body) > per_limit:
                body = body[:per_limit] + (
                    "\n…（本份已切片，全文已登记 Evidence，"
                    "用 view_evidence 按关键词检索。）"
                )
            parts.append(
                f"\n===== [{item['role']}] {item['objective']} =====\n{body}"
            )
        if running_now:
            lines = "\n".join(f"- {h}（{t}）" for h, t in running_now.items())
            parts.append(f"\n仍在运行：\n{lines}")
        return "\n".join(parts)

    # ── P6 Brain 按需顾问：计划级变更时咨询，Brain 只输出建议不改状态 ──
    async def consult_brain(trigger: str, context_summary: str = "") -> str:
        """就计划级变更咨询 Brain 顾问，获取作战计划调整建议。

        你仍是唯一任务状态变更者：Brain 只输出建议，计划落地仍由你用
        AddPlan/UpdatePlan/DeletePlan 执行。适合题型翻盘、计划项失败过半、
        范围扩容获批后等战略调整场景；常规推进不需要咨询。

        Args:
            trigger: 咨询动因，如"题型翻盘为 pwn"、"计划项 3/5 已失败"、
                "范围扩容获批，新增 10.10.10.0/24"。
            context_summary: 补充上下文（关键证据/失败路径摘要，简洁）。
        """
        if brain_agent is None:
            return "[不可用] 本轮未接入 Brain 顾问。"
        items_summary = "\n".join(
            f"- {item.get('id')} [{item.get('status')}] {str(item.get('content') or '')[:120]}"
            for item in mission.plan_items[:12]
        ) or "（无结构化计划项）"
        failed_summary = "\n".join(
            f"- {str(getattr(fp, 'reason', '') or fp)[:200]}"
            for fp in (mission.failed_paths or [])[-6:]
        ) or "（无）"
        mission.record("Orchestrator", "brain_consulted", trigger=str(trigger)[:300])
        store.save(mission)
        try:
            advice = await run_expert_reply_with_continuation(
                brain_agent,
                UserMsg(
                    name="Orchestrator",
                    content=(
                        "任务执行中咨询。以下是当前作战计划状态与近期失败路径。\n"
                        f"咨询动因：{str(trigger)[:500]}\n"
                        f"补充上下文：{str(context_summary)[:_win(2000)]}\n\n"
                        f"当前计划项：\n{items_summary}\n\n"
                        f"近期失败路径：\n{failed_summary}\n\n"
                        "请输出计划调整建议：需要新增/修改/删除/重排哪些计划项，"
                        "每条给出理由与退出条件；不要调用任何工具，直接输出建议正文。"
                    ),
                ),
                prefix="[Brain] ",
                on_event=event_callback,
                label="Brain",
            )
        except AgentMaxIterationsError:
            return "[Brain 顾问] 超迭代，本轮无建议输出；可稍后带更聚焦的动因重试。"
        text = str(advice or "").strip()
        if not text:
            return "[Brain 顾问] 本轮无建议输出；可稍后带更聚焦的动因重试。"
        return f"[Brain 顾问建议]\n{_bounded_report(text, limit=report_cap)}"

    async def request_exploitation_approval(reason: str) -> str:
        """首次进入攻击阶段（EXPLOITATION）前，请求人工批准。

        Args:
            reason: 进入攻击阶段的理由，概述计划执行的验证/利用动作及其证据依据。

        系统会自动附加上下文摘要（目标、侦察发现、作战计划等），
        帮助操作员做出有依据的决策。
        """
        if mission.exploitation_approved:
            return "[已批准] 本次任务的攻击阶段已获人工批准，无需重复申请，可直接 dispatch_attack。"
        if approval_callback is None:
            mission.exploitation_approval_status = "unavailable"
            mission.exploitation_approval_decision = "审批通道不可用"
            mission.exploitation_approval_resolved_at = datetime.now().astimezone().isoformat()
            mission.record(
                "Orchestrator", "exploitation_approval_unavailable", reason=reason,
            )
            store.save(mission)
            return (
                "[拒绝] 当前运行环境没有人工审批通道，无法获得攻击授权。"
                "请继续只做分析，或调用 complete_mission 如实结束任务。"
            )

        pending_plan_steps = [
            str(item.get("content") or "")
            for item in mission.plan_items
            if item.get("status") in {"pending", "in_progress"} and item.get("content")
        ]
        evidence_hint = (
            str(mission.findings[-1].get("report") or "")[:240]
            if mission.findings else "当前仅有计划上下文，执行前需再次核验证据"
        )
        base_steps = pending_plan_steps[:3] or ["依据现有证据确认目标与利用前置条件"]
        # 固定生成三个不同风险/深度的候选方案；用户可选择并调整执行优先级。
        approval_options: list[dict[str, Any]] = [
            {
                "id": "minimal-validation",
                "title": "最小化安全验证",
                "risk": "低",
                "summary": "优先使用单次、低影响、可回滚的验证动作确认漏洞，不扩大战果。",
                "steps": [base_steps[0], "执行最小化 PoC 并保存可复核证据", "获得验证结论后调用 complete_mission 或 continue 推进"],
            },
            {
                "id": "evidence-driven",
                "title": "证据驱动验证",
                "risk": "中",
                "summary": "按侦察证据和作战计划逐项验证，兼顾覆盖率与影响控制。",
                "steps": base_steps + ["确认成功条件、失败尝试与风险边界"],
            },
            {
                "id": "goal-oriented",
                "title": "目标导向验证",
                "risk": "中高",
                "summary": f"围绕任务目标“{mission.goal}”优先验证最可能形成完整攻击链的路径。",
                "steps": ["优先处理最高置信度攻击路径", *base_steps[:2], "达成任务目标或触及边界条件后，先评估攻击链完整性与影响面，再调用 complete_mission 或 continue 推进"],
            },
        ]

        # ── 构建扫描摘要，帮助操作员决策 ──
        scan_summary: dict[str, Any] = {
            "approval_type": "exploitation",
            "target": mission.target,
            "goal": mission.goal,
            "phase": mission.phase.value,
            "findings": mission.findings[-10:] if len(mission.findings) > 10 else mission.findings,
            "findings_count": len(mission.findings),
            "plan_items": mission.plan_items,
            "attack_steps": mission.attack_chain[-5:] if len(mission.attack_chain) > 5 else mission.attack_chain,
            "evidence_hint": evidence_hint,
            "approval_options": approval_options,
        }

        mission.exploitation_approval_status = "pending"
        mission.exploitation_approval_decision = ""
        mission.exploitation_approval_requested_at = datetime.now().astimezone().isoformat()
        mission.exploitation_approval_resolved_at = ""
        store.save(mission)
        approval_result = await approval_callback(reason, scan_summary)
        if isinstance(approval_result, dict):
            approved = bool(approval_result.get("approved"))
            selected_id = str(approval_result.get("selected_plan_id") or approval_options[0]["id"])
            selected_option = next(
                (option for option in approval_options if option["id"] == selected_id),
                approval_options[0],
            )
            priority_order = [
                str(value) for value in approval_result.get("priority_order", [])
                if any(option["id"] == str(value) for option in approval_options)
            ]
            for option in approval_options:
                if option["id"] not in priority_order:
                    priority_order.append(option["id"])
            decision = str(approval_result.get("decision") or ("批准" if approved else "拒绝"))
        else:
            approved = bool(approval_result)
            selected_option = approval_options[0]
            priority_order = [option["id"] for option in approval_options]
            decision = "批准" if approved else "拒绝"
        mission.record(
            "Orchestrator",
            "exploitation_approval",
            reason=reason,
            approved=approved,
            decision=decision,
            selected_plan_id=selected_option["id"],
            priority_order=priority_order,
        )
        mission.exploitation_approval_decision = decision
        mission.exploitation_approval_resolved_at = datetime.now().astimezone().isoformat()
        if approved:
            mission.exploitation_approved = True
            mission.exploitation_approval_status = "approved"
            mission.approved_attack_plan = {
                "selected": selected_option,
                "priority_order": priority_order,
                "approved_at_phase": mission.phase.value,
            }
            # 审批结果入检查点：崩溃恢复后不重复询问常规利用审批
            store.checkpoint(mission, "exploitation_approved")
            return (
                "[批准] 人工已批准进入攻击阶段。\n"
                f"选定方案：{selected_option['title']}（{selected_option['id']}）\n"
                f"方案优先级：{' > '.join(priority_order)}\n"
                "后续 dispatch_attack 必须优先遵循选定方案及用户调整后的顺序。"
            )
        mission.exploitation_approved = False
        mission.exploitation_approval_status = (
            "recon_requested" if "补充侦察" in decision else "denied"
        )
        store.save(mission)
        return (
            "[拒绝] 人工拒绝了本次攻击阶段授权。你可以选择：补充侦察收集更多依据、"
            "调整方案后重新申请批准，或调用 complete_mission 如实报告任务无法继续。"
        )

    async def request_scope_expansion(ip_or_cidr: str, evidence: str, reason: str = "") -> str:
        """请求将内网 IP 或网段纳入授权范围，经 ScopeAuditor 审核后生效。

        Args:
            ip_or_cidr: 待授权的 IP 地址（如 10.42.3.240）或网段（如 10.42.0.0/16）。
            evidence: 证据原文，必须包含该 IP 在侦察/攻击报告中的出现位置
                      （如 "Jolokia remoteAddr=10.42.3.240"）。
            reason: 补充说明为何需要访问该 IP（可选）。
        """
        mode = mission.mission_mode or (
            "authorized_pentest"
            if str((mission.target_spec or {}).get("kind") or "") == "network"
            else "ctf"
        )
        if mode == "ctf":
            return "[拒绝] CTF 模式使用题目固定范围，不允许调用 request_scope_expansion"
        if mode == "incident_response":
            return "[拒绝] 应急响应模式不允许扩展远程授权范围"
        if scope_registry is None:
            return "[拒绝] 授权范围注册表不可用，无法扩容"
        if scope_auditor is None:
            return "[拒绝] ScopeAuditor 未配置，无法审核扩容请求"

        import ipaddress
        # 基础格式校验
        try:
            if "/" in ip_or_cidr:
                ipaddress.ip_network(ip_or_cidr, strict=False)
            else:
                ipaddress.ip_address(ip_or_cidr)
        except ValueError:
            return f"[拒绝] 无效的 IP/CIDR 格式: {ip_or_cidr}"

        # 幂等短路：已经在有效范围内的目标不应再次触发人工审批。
        if "/" not in ip_or_cidr and scope_registry.is_ip_allowed(ip_or_cidr):
            return f"[已授权] {ip_or_cidr} 已在授权范围内，无需重复申请"

        # 范围扩展必须先经过独立的人工作业审批，再交由 ScopeAuditor
        # 做证据审计；不能用利用阶段审批替代目标范围审批。
        scope_summary = {
            "approval_type": "scope",
            "target": mission.target,
            "goal": mission.goal,
            "scope_request": {
                "target": ip_or_cidr,
                "evidence": evidence[:2000],
                "reason": reason[:1000],
            },
            "findings": mission.findings[-5:],
        }
        if approval_callback is not None:
            mission.scope_approval_status = "pending"
            mission.scope_approval_decision = ""
            mission.scope_approval_requested_at = datetime.now().astimezone().isoformat()
            store.save(mission)
            approval = await approval_callback(
                f"请求将 {ip_or_cidr} 纳入本次授权范围：{reason or '需要验证任务书声明目标'}",
                scope_summary,
            )
            approved_by_user = bool(approval.get("approved")) if isinstance(approval, dict) else bool(approval)
            decision = str(approval.get("decision") or ("批准" if approved_by_user else "拒绝")) if isinstance(approval, dict) else ("批准" if approved_by_user else "拒绝")
            mission.scope_approval_decision = decision
            mission.scope_approval_resolved_at = datetime.now().astimezone().isoformat()
            if not approved_by_user:
                mission.scope_approval_status = "denied"
                store.save(mission)
                return f"[拒绝] 用户未批准将 {ip_or_cidr} 纳入授权范围。"
        else:
            mission.scope_approval_status = "unavailable"
            store.save(mission)
            return "[拒绝] 当前没有范围审批通道，无法扩展授权范围"

        # 收集近期证据供 ScopeAuditor 审核
        recent_reports = []
        for f in mission.findings[-5:]:
            recent_reports.append(f"[{f.get('source','?')}] {f.get('report','')[:800]}")
        for a in mission.attack_chain[-3:]:
            recent_reports.append(f"[Attack:{a.get('objective','?')}] {a.get('report','')[:800]}")
        context = "\n---\n".join(recent_reports) if recent_reports else "（暂无侦察/攻击报告）"

        # 调用 ScopeAuditor 审核
        audit_prompt = (
            f"授权目标：{mission.target}\n"
            f"待审核 IP/网段：{ip_or_cidr}\n"
            f"提交证据：{evidence}\n"
            f"申请理由：{reason or '（无）'}\n\n"
            f"近期侦察/攻击报告（证据上下文）：\n{context}\n\n"
            f"请审核是否批准将 {ip_or_cidr} 纳入授权范围。"
        )
        result = await run_interruptible_agent_reply(
            scope_auditor,
            UserMsg(name="Orchestrator", content=audit_prompt),
            prefix="[ScopeAuditor] ",
            on_event=event_callback,
        )
        verdict = result.get_text_content() or "REJECTED\n（无输出）"

        approved = verdict.strip().upper().startswith("APPROVED")
        mission.record(
            "Orchestrator",
            "scope_expansion",
            ip_or_cidr=ip_or_cidr,
            evidence=evidence[:200],
            auditor_verdict=verdict[:200],
            approved=approved,
        )

        if approved:
            if "/" in ip_or_cidr:
                msg = scope_registry.add_network(ip_or_cidr, evidence, approved_by="ScopeAuditor")
            else:
                msg = scope_registry.add_ip(ip_or_cidr, evidence, approved_by="ScopeAuditor")
            # 持久化授权范围
            mission.authorized_scope = scope_registry.snapshot()
            store.save(mission)
            if event_callback:
                event_callback("scope_updated", **mission.authorized_scope)
            return f"{msg}\nScopeAuditor 意见：{verdict.split(chr(10), 1)[1] if chr(10) in verdict else verdict}"
        else:
            store.save(mission)
            return f"[拒绝] ScopeAuditor 拒绝了扩容请求。\n意见：{verdict}"

    def manage_hypothesis(
        operation: str,
        hypothesis_id: str = "",
        statement: str = "",
        status: str = "",
        confidence: float = -1.0,
        supporting_evidence: list[str] | None = None,
        opposing_evidence: list[str] | None = None,
        next_validation: str = "",
    ) -> dict:
        """新增或更新结构化 Hypothesis。

        Args:
            operation: propose 或 update。
            hypothesis_id: update 时必填，如 h1。
            statement: propose 时的假设正文。
            status: proposed/testing/supported/weakened/rejected/confirmed。
            confidence: 0~1；不修改时传 -1。
            supporting_evidence: 支持证据 ID 列表。
            opposing_evidence: 反对证据 ID 列表。
            next_validation: 下一步验证方向。
        """
        try:
            if operation == "propose":
                item = mission.add_hypothesis(
                    statement, confidence=0.5 if confidence < 0 else confidence,
                    next_validation=next_validation,
                )
            elif operation == "update":
                item = mission.update_hypothesis(
                    hypothesis_id,
                    status=status or None,
                    supporting_evidence=supporting_evidence,
                    opposing_evidence=opposing_evidence,
                    confidence=None if confidence < 0 else confidence,
                    next_validation=next_validation if next_validation else None,
                )
            else:
                return {"ok": False, "error": "operation 仅支持 propose/update"}
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        store.save(mission)
        if event_callback is not None:
            active = [
                value for value in mission.hypotheses
                if value.status not in {"rejected", "confirmed"}
            ]
            current = next(
                (value for value in reversed(active) if value.status == "testing"),
                active[-1] if active else None,
            )
            event_callback(
                "target_info",
                hypotheses=[{
                    "id": value.id,
                    "statement": value.statement,
                    "status": value.status,
                    "confidence": value.confidence,
                    "supporting_evidence": list(value.supporting_evidence),
                    "opposing_evidence": list(value.opposing_evidence),
                    "related_actions": list(value.related_actions),
                    "next_validation": value.next_validation,
                    "updated_at": value.updated_at,
                } for value in active[-12:]],
                active_hypothesis=({
                    "id": current.id,
                    "statement": current.statement,
                    "status": current.status,
                    "confidence": current.confidence,
                    "supporting_evidence": list(current.supporting_evidence),
                    "opposing_evidence": list(current.opposing_evidence),
                    "related_actions": list(current.related_actions),
                    "next_validation": current.next_validation,
                    "updated_at": current.updated_at,
                } if current else None),
                agent="Orchestrator",
            )
        return {"ok": True, "hypothesis": {
            "id": item.id, "statement": item.statement, "status": item.status,
            "confidence": item.confidence,
            "supporting_evidence": item.supporting_evidence,
            "opposing_evidence": item.opposing_evidence,
            "related_actions": item.related_actions,
            "next_validation": item.next_validation,
        }}

    def view_mission_state() -> dict:
        """查看有界决策状态；完整状态仍持久化，但不灌入 Agent Prompt。"""
        return {
            "context_layers": mission.context_layers(limit=8),
            "success": mission.success,
            "active_plan_item": mission.active_plan_item,
            "counts": {
                "evidence": len(mission.evidence_records),
                "actions": len(mission.action_history),
                "failed_paths": len(mission.failed_paths),
            },
        }

    async def _verify_findings() -> str:
        """终态前独立验证 pass：重放已登记 PoC，标注 verified/failed。

        只处理 confidence≥0.8 且带 replay_command 的攻击报告证据；
        无 runner（未注入，如 fast 模式）时全部标注 skipped 并返回说明。
        验证失败不阻断收尾——仅降 confidence 并在审计链留痕。
        执行策略：按命令中的目标 host 分桶，同 host 串行（PoC 可能有状态
        副作用），跨 host 并发（上限 3）；全局预算 120s，超预算的剩余项标
        skipped 留审计——避免 N 条 PoC × 45s 串行卡死收尾。
        """
        stats = {"verified": 0, "failed": 0, "skipped": 0, "unverified": 0}

        def _bucket_key(command: str) -> str:
            match = re.search(
                r"\d{1,3}(?:\.\d{1,3}){3}|[a-zA-Z][\w.-]+\.[a-zA-Z]{2,}",
                command,
            )
            return match.group(0) if match else "default"

        def _process(evidence, outcome: dict) -> None:
            expected_lines = evidence.verification.get("expected_lines") or []
            passed = (
                not outcome.get("error")
                and not outcome.get("timed_out")
                and outcome.get("returncode") == 0
                and verify_output_matches(outcome.get("stdout") or "", expected_lines)
            )
            verification = evidence.verification
            verification["status"] = "verified" if passed else "failed"
            verification["verified_at"] = datetime.now().isoformat(timespec="seconds")
            verification["detail"] = (
                f"rc={outcome.get('returncode')} "
                f"stdout_tail={str(outcome.get('stdout') or '')[-200:]!r}"
            )[:400]
            if passed:
                stats["verified"] += 1
                mission.record("Orchestrator", "finding_verification_passed", **{
                    "evidence_id": evidence.id,
                    "expected_fingerprint": verification.get("expected_fingerprint"),
                })
            else:
                stats["failed"] += 1
                evidence.confidence = min(evidence.confidence, 0.5)
                mission.record("Orchestrator", "finding_verification_failed", **{
                    "evidence_id": evidence.id,
                    "reason": outcome.get("error") or (
                        "timeout" if outcome.get("timed_out")
                        else f"rc={outcome.get('returncode')} 或期望输出未复现"),
                })

        buckets: dict[str, list] = {}
        for evidence in mission.evidence_records:
            if evidence.kind != "attack_report" or evidence.confidence < 0.8:
                continue
            verification = evidence.verification
            if verification is None:
                evidence.verification = {"status": "unverified"}
                stats["unverified"] += 1
                continue
            if verification.get("status") != "unverified":
                stats[verification.get("status", "skipped")] = stats.get(
                    verification.get("status", "skipped"), 0) + 1
                continue
            command = str(verification.get("replay_command") or "")
            if not command or verification_runner is None:
                verification["status"] = "skipped"
                stats["skipped"] += 1
                continue
            buckets.setdefault(_bucket_key(command), []).append(evidence)

        if buckets:
            loop = asyncio.get_running_loop()
            deadline = loop.time() + 120.0
            sem = asyncio.Semaphore(3)

            async def _run_bucket(items: list) -> None:
                async with sem:
                    for evidence in items:
                        if loop.time() >= deadline:
                            evidence.verification["status"] = "skipped"
                            evidence.verification["detail"] = "验证全局预算耗尽（120s）"
                            stats["skipped"] += 1
                            mission.record(
                                "Orchestrator", "finding_verification_skipped",
                                evidence_id=evidence.id, reason="budget",
                            )
                            continue
                        outcome = await verification_runner(
                            str(evidence.verification.get("replay_command") or ""),
                        )
                        _process(evidence, outcome)

            await asyncio.gather(*(_run_bucket(v) for v in buckets.values()))
        if stats["verified"] + stats["failed"] == 0:
            return ""
        total = stats["verified"] + stats["failed"]
        return (
            f"\n\n[验证器] 独立重放 PoC：✅verified={stats['verified']} "
            f"❌failed={stats['failed']}（skipped={stats['skipped']}，"
            f"无 PoC unverified={stats['unverified']}）。"
            f"验证失败的发现 confidence 已降至 ≤0.5，报告中标注待复核。"
        ) if total else ""

    async def complete_mission(success: bool, summary: str, flag: str = "") -> str:
        """结束任务并保存长期经验。

        Args:
            success: 是否已用证据确认达成任务目标。渗透模式
                （authorized_pentest/hybrid_taskbook）下判据是已验证漏洞与
                评估结论（含后渗透评估与攻击链闭环）是否支撑目标达成，
                不以获取 Flag 为唯一标准。
            summary: 包含证据、攻击链、失败尝试和结论的任务总结。
            flag: 可选达成证据：CTF 模式的 Flag 值，或渗透模式下发现的
                关键凭据/数据可达性证明；未发现时必须留空。
        """
        if mission.phase in {Phase.COMPLETED, Phase.FAILED}:
            return "[拒绝] 任务已经结束"
        # 机序化收尾闸门：应急响应（时间线+IOC）/ 等保测评（判定覆盖+台账）
        gate_message = ir_completion_gate(mission, success)
        if gate_message is None:
            gate_message = mlps_completion_gate(mission, success)
        if gate_message is not None:
            return gate_message
        # 验证闭环：终态迁移前独立重放已登记 PoC（不阻断收尾）
        try:
            verification_note = await _verify_findings()
            summary = summary + verification_note if verification_note else summary
        except Exception:  # noqa: BLE001 — 验证器异常不阻断收尾
            mission.record("Orchestrator", "finding_verification_error")
        mission.flag = flag.strip() or None
        mission.success = bool(success)
        mission.summary = summary
        terminal = Phase.COMPLETED if success else Phase.FAILED
        mission.transition(terminal, "Orchestrator 提交最终任务结论")
        # 确定性收尾：残留计划项不依赖 LLM 逐项 mark，终态统一处理
        for item in mission.plan_items:
            if item.get("status") == "in_progress":
                item["status"] = "completed" if success else "failed"
            elif item.get("status") == "pending":
                item["status"] = "skipped"
        store.checkpoint(mission, "mission_terminal")
        push_plan_update(mission, event_callback)
        # P0-D：任务终态前确定性提炼失败/成功教训并随长期记忆存档；
        # 提炼失败不阻断任务收尾（安全降级为空列表）。
        try:
            lessons = extract_lessons(
                failed_paths=mission.failed_paths,
                attack_chain=mission.attack_chain,
                success=mission.success,
            )
        except Exception:
            lessons = []
        save_mission(
            target=mission.target,
            goal=mission.goal,
            plan=mission.plan,
            attack_chain=mission.attack_chain,
            success=mission.success,
            summary=summary,
            flag=mission.flag,
            lessons=lessons,
        )
        outcome = f"success={mission.success}"
        if mission.flag:
            outcome += f", flag={mission.flag}"
        return f"[任务已结束] {outcome}"
    
    async def submit_nss_flag(flag: str) -> str:
        """向 NSSCTF Agent Arena 提交 Flag 并获取判定结果。

        仅当任务由 NSSCTF Arena 发起（携带 nss_context）时可用。
        平台按题目原生格式校验（不限定 NSSCTF{} 前缀）：候选应原样提交、
        保留其原有前缀（如 flag{...}、LitCTF{...}、NSSCTF{...}），
        禁止改写大小写或换壳——与已判错候选归一化同键的变体会被直接拦截。
        Args:
            flag: 候选 Flag（题目原生格式，如 flag{...} / LitCTF{...} / NSSCTF{...}）。
        """
        if not nss_context:
            mission.record("Orchestrator", "nss_submit_unavailable", flag=flag)
            store.save(mission)
            return "[不可用] 当前任务未接入 NSSCTF Arena，无法提交。请在 complete_mission 中报告 Flag。"
        attempt_id = nss_context.get("attempt_id")
        token = nss_context.get("token", "")
        api_base = nss_context.get("api_base", "https://www.nssctf.cn/api")
        if not attempt_id:
            return "[不可用] 缺少 attempt_id，无法提交。"

        candidate = (flag or "").strip()
        if not candidate:
            return "[拒绝] Flag 不能为空。"

        # ── 变体拦截：与已判错候选归一化同键（换壳/大小写变体）直接拒发，
        # 不消耗平台错误次数。依据：2026-11-15 通宵压测 attempt#13561 对
        # 正确内容 Y0u_know_broadca5t_att4ck 连续 6 次换壳/改写被判错。──
        candidate_key = normalize_flag_key(candidate)
        if candidate_key and candidate_key in (mission.nss_rejected_keys or []):
            mission.record("Orchestrator", "nss_submit_variant_blocked", flag=candidate)
            store.save(mission)
            return (
                "[拦截] 该候选与已判错的提交归一化后相同（仅包装壳/大小写差异），"
                "平台已对此内容消耗过错误机会。禁止提交其变体；"
                "请给出新的证据来源（哪个命令输出生成了它），"
                "或更换思路继续分析，不要围绕同一内容做格式改写。"
            )

        # 原生格式校验放宽：任意 `前缀{...}` 包装均放行（平台按原生格式判定）；
        # 仅对完全没有花括号包装的裸文本提示继续分析，不提交、不消耗错误次数
        if not re.match(r"^[A-Za-z][A-Za-z0-9_-]{0,31}\{.+\}$", candidate, re.S):
            mission.record("Orchestrator", "nss_submit_format_warning", flag=candidate)
            store.save(mission)
            return (
                f"[警告] '{candidate}' 未包裹花括号前缀，不像完整 flag"
                "（原生格式形如 flag{...}、LitCTF{...}、NSSCTF{...} 等）。"
                "请先确认候选完整后再提交。"
            )

        payload = {"flag": candidate}
        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }
        url = f"{api_base}/skill/agent/arena/attempt/{attempt_id}/submit/"
        try:
            async with httpx.AsyncClient(timeout=60.0) as client:
                resp = await client.post(url, json=payload, headers=headers)
            resp.raise_for_status()
            data = resp.json().get("data", {})
        except Exception as exc:
            mission.record("Orchestrator", "nss_submit_error", flag=candidate, error=str(exc))
            store.save(mission)
            return f"[提交失败] 请求异常: {exc}"

        correct = bool(data.get("correct"))
        remaining = data.get("remaining_wrong_attempts")
        mission.nss_submit = {
            "attempt_id": attempt_id,
            "flag": candidate,
            "correct": correct,
            "remaining_wrong_attempts": remaining,
            "api_base": api_base,
        }
        if not correct and candidate_key and candidate_key not in mission.nss_rejected_keys:
            mission.nss_rejected_keys.append(candidate_key)
        mission.record(
            "Orchestrator", "nss_submit",
            flag=candidate, correct=correct, remaining_wrong_attempts=remaining,
        )
        store.checkpoint(mission, "nss_flag_submitted")
        if event_callback:
            event_callback("nss_submit", **mission.nss_submit)
        if correct:
            mission.flag = candidate
            mission.success = True
            # MissionFinalizer：在线判定正确立即进入 COMPLETED，不再依赖
            # LLM 调用 complete_mission；残留计划项确定性收尾
            if mission.phase not in {Phase.COMPLETED, Phase.FAILED, Phase.CANCELLED}:
                mission.transition(Phase.COMPLETED, "NSS Flag 判定正确")
                for item in mission.plan_items:
                    if item.get("status") == "in_progress":
                        item["status"] = "completed"
                    elif item.get("status") == "pending":
                        item["status"] = "skipped"
            # 正确 Flag 提交立即固化终态信号，崩溃后仍能恢复为 completed
            store.checkpoint(mission, "nss_flag_correct")
            push_plan_update(mission, event_callback)
            return (
                f"[提交成功] ✅ NSSCTF 判定 Flag 正确！attempt_id={attempt_id}。"
                f"剩余错误次数: {remaining}。任务已标记完成，无需再调用 complete_mission。"
            )
        return (
            f"[提交失败] ❌ NSSCTF 判定 Flag 错误。剩余错误次数: {remaining}。"
            f"请分析失败原因，重新尝试或调用 complete_mission 如实收尾。"
        )


    async def submit_slab_flag(flag: str) -> str:
        """向 slab-match 平台提交 Flag 并获取判定结果。

        仅当任务由 slab-match 发起（携带 slab_context）时可用。
        Args:
            flag: 候选 Flag（DASCTF{...} / flag{...} 或花括号内内容）。
        """
        if not slab_context:
            mission.record("Orchestrator", "slab_submit_unavailable", flag=flag)
            store.save(mission)
            return "[不可用] 当前任务未接入 slab-match 平台，无法提交。请在 complete_mission 中报告 Flag。"
        exercise_id = slab_context.get("exercise_id")
        access_key = slab_context.get("access_key", "")
        api_base = slab_context.get("api_base", "https://pro.dasctf.com")
        if not exercise_id:
            return "[不可用] 缺少 exercise_id，无法提交。"

        candidate = (flag or "").strip()
        if not candidate:
            return "[拒绝] Flag 不能为空。"
        # 平台格式：DASCTF{...}/flag{...}，提交时仅需花括号内内容
        inner: str | None = None
        match = re.search(r"(?:DASCTF|flag)\{([^{}\r\n]+)\}", candidate)
        if match:
            inner = match.group(1).strip()
        elif candidate and "{" not in candidate and "}" not in candidate \
                and not any(ch.isspace() for ch in candidate):
            inner = candidate
        if not inner:
            mission.record("Orchestrator", "slab_submit_format_warning", flag=candidate)
            store.save(mission)
            return (
                f"[警告] Flag '{candidate[:80]}' 无法解析为平台格式"
                f"（DASCTF{{...}}/flag{{...}} 或纯内容），请确认候选值后再提交。"
            )

        payload = {"exerciseId": exercise_id, "flag": inner}
        headers = {
            "X-Agent-AccessKey": access_key,
            "Content-Type": "application/json",
            # 平台 WAF 拦截 python-httpx 默认 UA
            "User-Agent": "curl/8.5.0",
        }
        url = f"{api_base}/slab-match/api/v1/agent/answer-panel/answer"
        try:
            async with httpx.AsyncClient(timeout=60.0) as client:
                resp = await client.post(url, json=payload, headers=headers)
            resp.raise_for_status()
            body = resp.json()
            if body.get("code") != "00000":
                raise RuntimeError(f"slab API 错误 {body.get('code')}: {body.get('message', body)}")
            data = body.get("data", {})
        except Exception as exc:
            mission.record("Orchestrator", "slab_submit_error", flag=candidate, error=str(exc))
            store.save(mission)
            return f"[提交失败] 请求异常: {exc}"

        correct = bool(data.get("isCorrect"))
        mission.slab_submit = {
            "exercise_id": exercise_id,
            "flag": candidate,
            "submitted": inner,
            "correct": correct,
            "api_base": api_base,
        }
        mission.record(
            "Orchestrator", "slab_submit",
            flag=candidate, submitted=inner, correct=correct,
        )
        store.checkpoint(mission, "slab_flag_submitted")
        if event_callback:
            event_callback("slab_submit", **mission.slab_submit)
        if correct:
            mission.flag = candidate
            mission.success = True
            # 在线判定正确立即进入 COMPLETED，残留计划项确定性收尾
            if mission.phase not in {Phase.COMPLETED, Phase.FAILED, Phase.CANCELLED}:
                mission.transition(Phase.COMPLETED, "slab Flag 判定正确")
                for item in mission.plan_items:
                    if item.get("status") == "in_progress":
                        item["status"] = "completed"
                    elif item.get("status") == "pending":
                        item["status"] = "skipped"
            store.checkpoint(mission, "slab_flag_correct")
            push_plan_update(mission, event_callback)
            return (
                f"[提交成功] ✅ slab-match 判定 Flag 正确！exercise_id={exercise_id}。"
                f"任务已标记完成，无需再调用 complete_mission。"
            )
        return (
            f"[提交失败] ❌ slab-match 判定 Flag 错误（已提交 {inner}）。"
            f"请分析失败原因，重新尝试或调用 complete_mission 如实收尾。"
        )


    async def view_evidence(keyword: str = "", limit: int = 4) -> str:
        """按关键词检索任务证据原文（只读）。

        工具结果被截断时（提示"已截断"），用本工具检索对应证据的完整内容。
        返回总量有界（约 2800 字符）；带关键词时每条返回命中点前后窗口
        而非开头，命中不了再缩小 limit 或逐条检索。

        Args:
            keyword: 过滤关键词（不区分大小写，匹配证据来源/类型/内容），留空返回最近证据。
            limit: 最多返回条数（1~8，默认 4）。
        """
        try:
            limit_n = max(1, min(int(limit), 8))
        except (TypeError, ValueError):
            limit_n = 4
        needle = str(keyword or "").strip().lower()
        records = list(mission.evidence_records or [])
        total = len(records)
        if needle:
            records = [
                r for r in records
                if needle in str(getattr(r, "summary", "") or "").lower()
                or needle in str(getattr(r, "source", "") or "").lower()
                or needle in str(getattr(r, "kind", "") or "").lower()
            ]
        chosen = records[-limit_n:]
        if not chosen:
            return f"[证据] 无匹配证据（任务共 {total} 条证据记录）。"
        # 总预算切片：框架 tool_result_limit=2400 est-token 约束整个工具
        # 结果（≈3200 汉字），按条数均分避免必然二次截断+offload。
        per = max(200, 2800 // limit_n)
        parts = [f"任务共 {total} 条证据，当前展示 {len(chosen)} 条（每条 ≤{per} 字符，命中窗口优先）："]
        for r in chosen:
            verification = getattr(r, "verification", None)
            verify_note = (
                f"；验证结果={str(verification)[:300]}" if verification else ""
            )
            body = str(getattr(r, "summary", "") or "")
            if len(body) > per:
                if needle:
                    idx = body.lower().find(needle)
                    if idx < 0:
                        idx = 0
                    start = max(0, idx - per // 4)
                    body = (
                        ("…" if start > 0 else "")
                        + body[start:start + per]
                        + "…（片段，全文更长）"
                    )
                else:
                    body = body[:per] + "…（截断，带关键词重查可取命中窗口）"
            parts.append(
                f"\n===== 证据 {getattr(r, 'id', '?')}（来源 {getattr(r, 'source', '?')}"
                f" / 类型 {getattr(r, 'kind', '?')}）=====\n"
                f"{body}{verify_note}"
            )
        chain = mission.attack_chain or []
        if chain:
            parts.append("\n===== 最近攻击步骤 =====")
            for step in chain[-3:]:
                parts.append(f"- {str(getattr(step, 'objective', '') or step)[:200]}")
        return "\n".join(parts)

    if qa_readonly:
        # 复盘问答模式（任务终态后追问）：仅保留只读工具，派遣/审批/计划
        # 维护/收尾全部不注册；系统提示切换为问答约束。终态下 transition()
        # 硬闸（TaskState）兜底任何漏网的状态变更尝试。
        qa_tools = [
            AllowedFunctionTool(view_mission_state, is_read_only=True),
            create_list_plan_tool(mission),
            create_query_memory_tool(),
            AllowedFunctionTool(view_evidence, is_read_only=True),
        ]
        if workspace_root:
            qa_tools.extend(create_workspace_tools(workspace_root))
        qa_agent = Agent(
            name=ORCHESTRATOR_EXPERT,
            system_prompt=(
                ORCHESTRATOR_SYS_PROMPT
                + "\n\n（复盘问答模式）任务已进入终态：你现在是复盘问答助手，"
                "基于你记忆中的完整执行过程回答操作员提问（侦察发现、攻击路径、"
                "Flag/关键凭据的由来、失败尝试与原因等）。只能使用只读工具"
                "（任务状态/证据原文/计划/长期记忆）核实细节；派遣、审批、计划"
                "维护与收尾工具已全部移除，不得尝试变更任务状态或执行写操作。"
                "直接回答，语言精炼，引用证据编号佐证。"
            ),
            model=model,
            toolkit=StrictJSONToolkit(tools=qa_tools),
            react_config=ReActConfig(
                max_iters=max_iters, interruption_raise_cancelled_error=True,
            ),
            offloader=offloader,
            context_config=context_config,
            state=state,
        )
        qa_agent._lingshu_bg = {"ready": [], "running": {}, "busy_roles": set()}
        return qa_agent

    tools = [
        AllowedFunctionTool(dispatch_recon, is_concurrency_safe=False),
        AllowedFunctionTool(dispatch_attack, is_concurrency_safe=False),
        AllowedFunctionTool(manage_hypothesis, is_concurrency_safe=False),
        AllowedFunctionTool(view_mission_state, is_read_only=True),
        create_add_plan_tool(mission, store, event_callback, default_origin="orchestrator"),
        create_update_plan_tool(mission, store, event_callback),
        create_delete_plan_tool(mission, store, event_callback),
        create_list_plan_tool(mission),
        AllowedFunctionTool(complete_mission, is_concurrency_safe=False),
        AllowedFunctionTool(request_exploitation_approval, is_concurrency_safe=False),
        create_query_memory_tool(),
    ]
    category = str((mission.category_decision or {}).get("primary") or "unknown")
    target_kind = str((mission.target_spec or {}).get("kind") or "")
    # 题型可在运行期依据新证据切换。始终注册本地逆向能力，使 Web→reverse
    # 等切换无需重建 Orchestrator；真正的执行仍受 ScopeRegistry 与工具闸门约束。
    tools.append(AllowedFunctionTool(dispatch_reverse, is_concurrency_safe=False))
    # P5：后台派遣收取（recon/reverse 可与其他角色并行，报告经此收取）
    tools.append(AllowedFunctionTool(check_experts, is_read_only=True))
    # 证据原文检索：报告回灌被 _bounded_report 截断后的权威"读回"途径
    tools.append(AllowedFunctionTool(view_evidence, is_read_only=True))
    # 工作区只读文件工具：AgentScope 超长工具结果会截断落盘为
    # sessions/<role>/tool_result-*.txt 并提示可读该文件——必须真的给
    # 读取工具，否则模型会把 Read 调用写成正文文本（498e11b4 复盘）。
    if workspace_root:
        tools.extend(create_workspace_tools(workspace_root))
    mode = mission.mission_mode or (
        "authorized_pentest" if target_kind == "network" else "ctf"
    )
    if mode in {"authorized_pentest", "hybrid_taskbook"}:
        tools.append(AllowedFunctionTool(request_scope_expansion, is_concurrency_safe=False))

    async def dispatch_task(role: str, objective: str, options: dict | None = None) -> str:
        """统一派工入口（M1）：按角色路由到既有执行体，入口统一过 governor。

        Args:
            role: recon / attack / reverse / hunt / detect
            objective: 一句话聚焦目标，必须自包含
            options: 角色专属参数——recon: route/hypothesis_id/background；
                attack: target_info/service/cve/hypothesis_id；
                reverse: binary_path（必填）/hypothesis_id/background
        """
        from agent import governor as _governor

        key = str(role or "").strip().lower()
        opts = dict(options or {})
        available = ["recon", "attack", "reverse"] + sorted((extra_experts or {}).keys())
        rejection = _governor.check_dispatch(
            mission, key, objective, available_roles=available,
        )
        if rejection:
            return rejection
        if key == "recon":
            return await dispatch_recon(
                focus=str(objective),
                hypothesis_id=str(opts.get("hypothesis_id") or ""),
                route=str(opts.get("route") or "auto"),
                background=bool(opts.get("background", False)),
            )
        if key == "attack":
            return await dispatch_attack(
                target_info=str(opts.get("target_info") or ""),
                objective=str(objective),
                service=str(opts.get("service") or ""),
                cve=str(opts.get("cve") or ""),
                hypothesis_id=str(opts.get("hypothesis_id") or ""),
            )
        if key == "reverse":
            binary_path = str(opts.get("binary_path") or "").strip()
            if not binary_path:
                return "[拒绝派工] reverse 需要 options.binary_path 指定二进制路径。"
            return await dispatch_reverse(
                binary_path=binary_path,
                objective=str(objective),
                hypothesis_id=str(opts.get("hypothesis_id") or ""),
                background=bool(opts.get("background", False)),
            )
        if extra_experts and key in extra_experts:
            return await dispatch_expert(key, objective)
        return f"未知角色 {key!r}。可派：{', '.join(available)}。"

    if extra_experts:
        async def dispatch_expert(role: str, objective: str) -> str:
            """派遣辅助专家（hunt/detect）执行只读聚焦任务。

            Args:
                role: hunt（日志/流量检索、输出时间线）或 detect（写 YARA 规则并自验）
                objective: 一句话聚焦目标，必须自包含（专家看不到调度者对话）
            """
            key = str(role or "").strip().lower()
            expert = extra_experts.get(key)
            if expert is None:
                return (
                    f"未启用 {key!r} 专家。当前可用：{', '.join(sorted(extra_experts))}。"
                    "侦察/攻击/逆向请用各自的 dispatch 工具。"
                )
            from agent import governor as _governor

            rejection = _governor.check_dispatch(
                mission, key, objective, available_roles=list(extra_experts),
            )
            if rejection:
                return rejection
            facts_before = len(mission.facts)
            try:
                report = await run_expert_reply_with_continuation(
                    expert,
                    UserMsg(name=ORCHESTRATOR_EXPERT, content=(
                        f"本轮任务：{str(objective)[:2000]}\n"
                        "完成后立即输出最终报告（结论/证据/时间线/建议），禁止继续调用工具。"
                    )),
                    prefix=f"[{key}] ",
                    on_event=event_callback,
                    label=key,
                )
            except Exception as exc:  # noqa: BLE001 - 专家失败返回给调度者决策
                mission.record(
                    "Orchestrator", "expert_failed", role=key, error=str(exc)[:300],
                )
                store.save(mission)
                return f"专家执行失败：{exc}。请调整目标重派或换角色。"
            text = str(report or "").strip()
            evidence = mission.add_evidence(
                key,
                f"{key}_report",
                text or "（空报告）",
                category=str((mission.category_decision or {}).get("primary") or ""),
                confidence=0.8,
            )
            if text:
                mission.add_finding(key, text)
            mission.record(
                "Orchestrator", "aux_expert_completed", role=key,
                evidence_id=evidence.id,
                facts_added=len(mission.facts) - facts_before,
            )
            store.checkpoint(mission, f"{key}_report_received")
            return text[:6000] or f"（{key} 未返回报告，可重派或改派其他角色）"

        tools.append(AllowedFunctionTool(dispatch_expert, is_concurrency_safe=False))

    tools.append(AllowedFunctionTool(dispatch_task, is_concurrency_safe=False))

    if mode == "incident_response":
        from Tools import Containment as _containment

        async def contain_preview(kind: str, target: str) -> str:
            """预览一个处置动作：返回将执行的命令、回滚命令与可逆性（不执行）。

            Args:
                kind: block_ip / unblock_ip / quarantine_file / restore_file / kill_process
                target: IP 地址、绝对文件路径或 PID
            """
            try:
                plan = _containment.preview(kind, target)
            except _containment.ContainmentError as exc:
                return f"[处置预览失败] {exc}"
            lines = [
                f"[处置预览] {plan['summary']}",
                f"- 目标：{plan['target']}",
                f"- 将执行：{plan['command']}",
                f"- 回滚命令：{plan['rollback'] or '（无，不可逆）'}",
                f"- 可逆：{'是' if plan['reversible'] else '否'}",
            ]
            if plan.get("note"):
                lines.append(f"- 说明：{plan['note']}")
            lines.append(
                "执行需要操作员在控制台授权处置（Agent 无法自行授权）；"
                "未授权时 contain_apply 会被拒绝。"
            )
            return "\n".join(lines)

        async def contain_apply(kind: str, target: str) -> str:
            """执行一个已预览的处置动作；需要操作员先授权处置。

            Args:
                kind: 与 contain_preview 相同
                target: 与 contain_preview 相同
            """
            try:
                plan = _containment.build_plan(kind, target)
                # 封禁类动作只对"授权范围内"或"已登记的攻击者基础设施"生效，
                # 防止模型拿任意公网 IP 去改本机防火墙。
                if plan.kind in {"block_ip", "unblock_ip"} and not (
                    scope_registry is not None
                    and (
                        scope_registry.is_ip_allowed(plan.target)
                        or scope_registry.is_observer(plan.target)
                    )
                ):
                    return (
                        f"[处置被拒] {plan.target} 既不在授权范围内、也未登记为观测对象。"
                        "IR 任务里攻击者 IP 会随 IOC 抽取自动登记；其他情况请先走范围审批。"
                    )
                result = await _containment.execute_plan(
                    plan,
                    approved=(
                        bool(mission.containment_approved)
                        or _containment.has_consent(mission.session_id)
                    ),
                )
            except _containment.ContainmentError as exc:
                return f"[处置被拒] {exc}"
            record = {
                "kind": plan.kind,
                "target": plan.target,
                "command": plan.command,
                "rollback": plan.rollback,
                "reversible": plan.reversible,
                "result": result,
            }
            mission.containment_actions.append(record)
            mission.record(
                "Orchestrator", "containment_applied",
                kind=plan.kind, target=plan.target,
                returncode=result.get("returncode"),
            )
            store.checkpoint(mission, "containment_applied")
            return (
                f"[处置已执行] {plan.kind} → {plan.target}\n"
                f"命令：{plan.command}\n"
                f"返回码：{result.get('returncode')}"
                + (f"\n回滚：contain_revert（或 {plan.rollback}）" if plan.rollback else "")
            )

        async def contain_revert(kind: str, target: str) -> str:
            """回滚最近一次同类处置动作（按记录顺序倒序查找）。

            Args:
                kind: 与 contain_preview 相同
                target: 与 contain_preview 相同
            """
            for record in reversed(mission.containment_actions):
                if record.get("kind") != kind or record.get("target") != target:
                    continue
                rollback = str(record.get("rollback") or "")
                if not rollback:
                    return "[处置回滚失败] 该动作没有回滚命令（不可逆）。"
                result = await _containment.run_command(rollback)
                mission.record(
                    "Orchestrator", "containment_reverted",
                    kind=kind, target=target,
                    returncode=result.get("returncode"),
                )
                store.checkpoint(mission, "containment_reverted")
                return (
                    f"[处置已回滚] {kind} → {target}\n"
                    f"命令：{rollback}\n返回码：{result.get('returncode')}"
                )
            return "[处置回滚失败] 没有找到匹配的处置记录。"

        for _tool in (contain_preview, contain_apply, contain_revert):
            tools.append(AllowedFunctionTool(_tool, is_concurrency_safe=False))

    # ── C2 作战通道（M4）────────────────────────────────
    # 只在进攻类任务模式注册；IR/等保不提供（取证只读、测评不改目标）。
    # 工具存在 ≠ 可用：动作层还会校验 exploit 审批 + 操作员 C2 授权 + 范围。
    if mode in {"ctf", "authorized_pentest", "hybrid_taskbook"}:
        from Tools import C2 as _c2

        def _record_c2(action: str, result: dict[str, Any]) -> None:
            record = {
                "action": action,
                **{
                    key: result.get(key) for key in (
                        "host", "session_id", "job_id", "path",
                        "payload", "lhost", "lport",
                    )
                    if result.get(key) not in (None, "")
                },
            }
            if action == "exec":
                record["command"] = str(result.get("command") or "")[:180]
                record["output_chars"] = len(str(result.get("output") or ""))
            mission.c2_actions.append(record)
            if len(mission.c2_actions) > 100:
                del mission.c2_actions[:-100]
            mission.record(
                "Orchestrator", "c2_action", action=action,
                **{key: value for key, value in record.items() if key != "action"},
            )
            store.checkpoint(mission, f"c2_{action}")

        async def c2(
            action: str,
            payload: str = "",
            lhost: str = "",
            lport: int = 0,
            job_id: str = "",
            session_id: str = "",
            command: str = "",
            fmt: str = "elf",
            output: str = "",
            timeout: int = 20,
        ) -> str:
            """C2 作战通道（Metasploit RPC）：监听器、会话命令与载荷生成。

            需要操作员先在控制台授权 C2（利用审批不等于 C2 授权）；未授权时
            所有动作都会被拒绝。会话命令与结束会话还要求会话主机在授权范围内。

            Args:
                action: status / listener / sessions / exec / stop_job / kill_session / generate
                payload: 反向 payload（白名单：linux|windows x64|x86 的 meterpreter/shell reverse_tcp）
                lhost: 回连地址，仅本机地址或 LINGSHU_C2_LHOST_ALLOWLIST 白名单
                lport: 监听端口（1..65535）
                job_id: listener 作业 id（stop_job 用）
                session_id: 会话 id（exec / kill_session 用）
                command: 单行命令（exec 用；拒绝多行脚本）
                fmt: 载荷格式 elf / exe / raw / ps1 / python（generate 用）
                output: 工作区内相对输出路径（generate 用）
                timeout: exec 收集输出的最长秒数（默认 20）
            """
            act = str(action or "").strip().lower()
            try:
                if act == "status":
                    status = await _c2.status()
                    if not status.get("available"):
                        return f"[C2 不可用] {status.get('error') or 'msfrpcd 未就绪'}"
                    jobs = status.get("jobs") or []
                    sessions = status.get("sessions") or []
                    lines = [
                        f"[C2 状态] msfrpcd {status.get('version') or '?'} 可用",
                        f"- 监听作业：{len(jobs)}",
                        *[f"  · {job['id']} {job['name']}" for job in jobs[:10]],
                        f"- 活动会话：{len(sessions)}",
                        *[
                            f"  · {item['id']} {item['type']} @ {item['host']} "
                            f"via {item['via']}"
                            for item in sessions[:10]
                        ],
                    ]
                    return "\n".join(lines)
                if act == "listener":
                    result = await _c2.start_listener(
                        payload, lhost, lport, mission=mission,
                    )
                    _record_c2("listener", {
                        **result, "target": f"{result['lhost']}:{result['lport']}",
                    })
                    return (
                        f"[C2 监听器已启动] job={result['job_id']} "
                        f"payload={result['payload']} "
                        f"lhost={result['lhost']} lport={result['lport']}\n"
                        "等待目标回连后，用 action=sessions 查看会话。"
                    )
                if act in {"sessions", "list_sessions"}:
                    sessions = await _c2.list_sessions(mission=mission)
                    if not sessions:
                        return "[C2 会话] 当前没有活动会话。"
                    return "\n".join([
                        "[C2 会话]",
                        *[
                            f"- {item['id']} {item['type']} @ {item['host']} "
                            f"via {item['via']} | {item['info']}"
                            for item in sessions
                        ],
                    ])
                if act == "exec":
                    result = await _c2.session_exec(
                        session_id, command,
                        mission=mission,
                        scope_registry=scope_registry,
                        timeout=float(timeout),
                    )
                    _record_c2("exec", result)
                    note = "\n（输出已截断，完整结果见会话工作区）" if result["truncated"] else ""
                    return (
                        f"[C2 会话输出] {result['host']}（session {result['session_id']}）\n"
                        f"$ {result['command']}\n{result['output'] or '（无输出）'}{note}"
                    )
                if act == "stop_job":
                    result = await _c2.stop_job(job_id, mission=mission)
                    _record_c2("stop_job", result)
                    return f"[C2 监听器已停止] job={result['job_id']}"
                if act == "kill_session":
                    result = await _c2.kill_session(
                        session_id, mission=mission, scope_registry=scope_registry,
                    )
                    _record_c2("kill_session", result)
                    return f"[C2 会话已结束] {result['session_id']} @ {result['host']}"
                if act == "generate":
                    if not workspace_root:
                        return "[C2 载荷生成失败] 当前任务没有工作区，无法落盘。"
                    result = await _c2.generate_payload(
                        payload, lhost, lport,
                        root=workspace_root, output=output, fmt=fmt,
                        mission=mission,
                    )
                    _record_c2("generate", result)
                    return (
                        f"[C2 载荷已生成] {result['path']} "
                        f"({result['size']} bytes, sha256={result['sha256'][:16]}…)\n"
                        f"payload={result['payload']} lhost={result['lhost']} "
                        f"lport={result['lport']} format={result['format']}"
                    )
                return (
                    f"[C2 未知动作] {act or '(空)'}；可用: "
                    "status / listener / sessions / exec / stop_job / kill_session / generate"
                )
            except _c2.C2Error as exc:
                return f"[C2 拒绝] {exc}"
            except _c2.C2Unavailable as exc:
                return f"[C2 不可用] {exc}"

        tools.append(AllowedFunctionTool(c2, is_concurrency_safe=False))

    if nss_context:
        tools.append(AllowedFunctionTool(submit_nss_flag, is_concurrency_safe=False))
    if slab_context:
        tools.append(AllowedFunctionTool(submit_slab_flag, is_concurrency_safe=False))
    if brain_agent is not None:
        tools.append(AllowedFunctionTool(consult_brain, is_concurrency_safe=False))
    enabled_capabilities = [
        "recon", "attack", "hypothesis", "plan", "state", "approval", "memory",
        "background_dispatch", "check_experts", "view_evidence",
    ]
    if mode in {"ctf", "authorized_pentest", "hybrid_taskbook"}:
        enabled_capabilities.append("c2")
    if workspace_root:
        enabled_capabilities.append("workspace_files")
    if artifact_recon_agent is not None:
        enabled_capabilities.append("artifact_recon")
    if network_recon_agent is not None:
        enabled_capabilities.append("network_recon")
    enabled_capabilities.append("reverse")
    if mode in {"authorized_pentest", "hybrid_taskbook"}:
        enabled_capabilities.append("scope_expansion")
    if nss_context:
        enabled_capabilities.append("nss_submit")
    if slab_context:
        enabled_capabilities.append("slab_submit")
    if brain_agent is not None:
        enabled_capabilities.append("brain_advisor")
    orchestrator_prompt = (
        ORCHESTRATOR_SYS_PROMPT
        + "\n本轮已启用职责："
        + ", ".join(enabled_capabilities)
        + "。"
    )
    agent = Agent(
        name=ORCHESTRATOR_EXPERT,
        system_prompt=orchestrator_prompt,
        model=model,
        toolkit=StrictJSONToolkit(tools=tools),
        react_config=ReActConfig(max_iters=max_iters, interruption_raise_cancelled_error=True),
        offloader=offloader,
        context_config=context_config,
        state=state,
    )
    # 主循环窥视通道：后台报告就绪时由 main 主循环注入收取提示
    # （与 fast 模式 Captain 同机制，_fast_pending_report_hint 通用读取）
    agent._lingshu_bg = bg_state
    return agent

# 超过 20轮自动提出窗口显示是否迭代

# 审核多方案选择，默认第一个，给用户选择

#
