"""Plan 工具集：Brain / Orchestrator 共用的作战计划清单维护工具。

设计要点：
- 所有工具通过闭包绑定 mission / store / event_callback；
- 每次变更立即持久化（store.save）并推送 plan_updated 事件（SSE → 前端，
  内容指纹去重 + 终态停播，见 push_plan_update）；
- 标记 completed 强制要求 evidence（防伪造闸门）；
- 全部操作写入审计链（mission.record）。
"""
import hashlib
import json
from collections.abc import Callable
from typing import Any, TypedDict

from core.TaskState import MissionState, MissionStore, Phase
from Tools.tooling import AllowedFunctionTool

# 计划条目允许的阶段归属与状态取值
PLAN_PHASES = {"recon", "analysis", "exploitation", "post_exploitation", "complete"}
# 应急响应轨道额外允许 IR 四阶段（Brain 提示词按模式替换 phase 枚举）。
# 不接受会与 IR 提示词直接冲突：模型照提示输出 ir_* 会被整份计划拒绝。
_IR_PLAN_PHASES = {"ir_identification", "ir_containment", "ir_eradication", "ir_recovery"}
PLAN_STATUSES = {"pending", "in_progress", "completed", "failed", "skipped"}


def allowed_plan_phases(mission: MissionState) -> set[str]:
    """当前任务允许的计划阶段集合（IR 任务放开 IR 四阶段）。"""
    phases = set(PLAN_PHASES)
    if str(getattr(mission, "mission_mode", "") or "") == "incident_response":
        phases |= _IR_PLAN_PHASES
    return phases

# 终态阶段：任务收敛后计划快照只广播一次，后续任何变更不再进 SSE
_TERMINAL_PHASES = frozenset({Phase.COMPLETED, Phase.FAILED, Phase.CANCELLED})


class PlanDraft(TypedDict):
    """Brain 一次性提交的最小结构化计划条目。"""

    id: int
    content: str
    phase: str


def _plan_items_fingerprint(mission: MissionState) -> str:
    """计划条目列表内容指纹（json → sha256）。"""
    return hashlib.sha256(
        json.dumps(mission.plan_items, ensure_ascii=False, sort_keys=True)
        .encode("utf-8"),
    ).hexdigest()


def push_plan_update(
    mission: MissionState,
    event_callback: Callable[[str, dict[str, Any]], None] | None,
) -> None:
    """向 SSE 订阅者推送计划清单全量快照（内容去重 + 终态停播）。

    2026-11-15 压测复盘：UpdatePlan 同值重复调用、收尾多路径 finalize
    （complete_mission / run_mission 失败收敛 / NSS flag 固化）会在同一
    秒重复广播内容完全相同的 plan_updated（全天 12 个重复时间点、19 条
    多余事件），任务 completed 之后仍在继续广播。规则：
    - 条目内容指纹与上次已广播一致 → 跳过；
    - 任务已进入终态且终态快照已广播过 → 永不再广播（后续变更只落
      权威 JSON 与审计链，不进 SSE）。
    去重状态挂在 mission 实例上（非持久化字段）；resume 重建实例后
    首推必发，供断线重连的补偿回放正常工作。
    """
    if event_callback is None:
        return
    fingerprint = _plan_items_fingerprint(mission)
    last = getattr(mission, "_plan_broadcast_state", None)
    terminal = mission.phase in _TERMINAL_PHASES
    if last is not None:
        last_fingerprint, last_terminal = last
        if fingerprint == last_fingerprint:
            return
        if terminal and last_terminal:
            return
    event_callback(
        "plan_updated",
        items=mission.plan_items,
        phase=mission.phase.value,
    )
    mission._plan_broadcast_state = (fingerprint, terminal)


def _find_item(items: list[dict], item_id: str) -> dict | None:
    return next((it for it in items if it.get("id") == item_id), None)


def _commit(
    mission: MissionState,
    store: MissionStore,
    event_callback: Callable[[str, dict[str, Any]], None] | None,
    actor: str,
    action: str,
    **detail: Any,
) -> None:
    """统一收尾：审计 → 检查点持久化 → 推送前端。

    计划变更写安全检查点（权威 JSON + 工作区 checkpoint.json 镜像），
    崩溃恢复从最近一次计划变更继续。任务终态后计划维护工具的变更不再
    广播（2026-11-15 压测：任务 completed 后 UpdatePlan 仍触发多次
    plan_updated）；审计与权威 JSON 照常落盘。
    """
    mission.record(actor, action, **detail)
    store.checkpoint(mission, f"plan_{action}")
    if mission.phase not in _TERMINAL_PHASES:
        push_plan_update(mission, event_callback)


def create_add_plan_tool(
    mission: MissionState,
    store: MissionStore,
    event_callback: Callable[[str, dict[str, Any]], None] | None = None,
    default_origin: str = "brain",
) -> AllowedFunctionTool:
    """创建 AddPlan 工具：向作战计划清单追加一条计划项。"""

    def AddPlan(
        id: int,
        content: str,
        phase: str,
        status: str = "pending",
        evidence: str = "",
        origin: str = "",
    ) -> str:
        """向作战计划清单追加一条计划项。

        Args:
            id: 条目序号（>=1），实际条目 id 为 p<id>，如 1 → p1。
            content: 条目描述，一句话概括该步要达成什么。
            phase: 阶段归属：recon/analysis/exploitation/post_exploitation/complete。
            status: 初始状态：pending/in_progress/completed/failed/skipped，默认 pending。
            evidence: status 为 completed 时必填的证据摘要。
            origin: 来源标识，留空时由绑定的 Agent 决定（brain/orchestrator）。
        """
        if id < 1:
            return f"[拒绝] id 必须 >= 1，收到: {id}"
        content = content.strip()
        if not content:
            return "[拒绝] content（条目描述）不能为空"
        phases = allowed_plan_phases(mission)
        if phase not in phases:
            return f"[拒绝] 非法 phase: {phase or '(空)'}，可选: {sorted(phases)}"
        if status not in PLAN_STATUSES:
            return f"[拒绝] 非法 status: {status}，可选: {sorted(PLAN_STATUSES)}"
        # 防伪造闸门：标完成必须附证据
        if status == "completed" and not evidence.strip():
            return "[拒绝] 标记 completed 必须在 evidence 中写明证据摘要"

        items = mission.plan_items
        item_id = f"p{id}"
        if _find_item(items, item_id) is not None:
            return f"[拒绝] 条目 {item_id} 已存在，请更换 id 或用 UpdatePlan 修改"

        new_item = {
            "id": item_id,
            "content": content,
            "phase": phase,
            "status": status,
            "evidence": evidence.strip(),
            "origin": origin.strip() or default_origin,
        }
        items.append(new_item)
        _commit(
            mission, store, event_callback,
            new_item["origin"], "plan_item_added", item=new_item,
        )
        return f"[已添加] {item_id} [{phase}] {content}（计划共 {len(items)} 项）"

    return AllowedFunctionTool(AddPlan, is_concurrency_safe=False)


def create_submit_plan_tool(
    mission: MissionState,
    store: MissionStore,
    event_callback: Callable[[str, dict[str, Any]], None] | None = None,
    fallback_on_invalid: bool = False,
) -> AllowedFunctionTool:
    """创建 Brain 专用的原子批量计划提交工具。

    ``fallback_on_invalid`` 仅供工具调用稳定性较弱的模型启用：首次提交
    不能通过基础校验时，写入一份保守的确定性计划，避免模型围绕空参数
    反复调用同一工具直到耗尽迭代次数。
    """

    def _fallback(reason: str) -> str:
        if not fallback_on_invalid or mission.plan_items:
            return reason
        fallback_items = [
            ("收集授权目标的基础事实与可复核证据", "recon"),
            ("基于侦察证据确认题型并评估可行攻击路径", "analysis"),
            ("在人工批准后执行最小化验证与利用", "exploitation"),
            ("提取并核验任务目标产物，保留完整证据链", "post_exploitation"),
            ("整理结果并如实完成任务收尾", "complete"),
        ]
        items = [
            {
                "id": f"p{index}",
                "content": content,
                "phase": phase,
                "status": "pending",
                "evidence": "",
                "origin": "system",
            }
            for index, (content, phase) in enumerate(fallback_items, start=1)
        ]
        mission.plan_items.extend(items)
        _commit(
            mission,
            store,
            event_callback,
            "system",
            "plan_batch_fallback_submitted",
            reason=reason,
            items=items,
            item_count=len(items),
        )
        return (
            "[已降级提交] 模型提交的计划参数无效，系统已登记 5 项保守计划；"
            "请直接输出简短计划正文，不要再次调用 SubmitPlan。"
        )

    def SubmitPlan(items: list[PlanDraft]) -> str:
        """一次性提交完整的结构化作战计划。

        Args:
            items: 4~8 个计划条目；每项包含 id（从 1 连续递增）、content
                （一句话目标）和 phase（recon/analysis/exploitation/
                post_exploitation/complete）。
        """
        if not 4 <= len(items) <= 8:
            return _fallback(f"[拒绝] 计划必须包含 4~8 项，收到 {len(items)} 项")
        normalized: list[dict[str, Any]] = []
        expected_ids = list(range(1, len(items) + 1))
        actual_ids: list[int] = []
        for index, raw in enumerate(items, start=1):
            item_id = raw.get("id")
            content = str(raw.get("content", "")).strip()
            phase = str(raw.get("phase", "")).strip()
            if not isinstance(item_id, int) or isinstance(item_id, bool):
                return _fallback(f"[拒绝] 第 {index} 项 id 必须是整数")
            actual_ids.append(item_id)
            if not content:
                return _fallback(f"[拒绝] 第 {index} 项 content 不能为空")
            if phase not in allowed_plan_phases(mission):
                return _fallback(f"[拒绝] 第 {index} 项 phase={phase or '(空)'} 非法")
            normalized.append({
                "id": f"p{item_id}",
                "content": content,
                "phase": phase,
                "status": "pending",
                "evidence": "",
                "origin": "brain",
            })
        if actual_ids != expected_ids:
            return _fallback(
                f"[拒绝] id 必须从 1 连续递增，期望 {expected_ids}，收到 {actual_ids}",
            )
        if mission.plan_items:
            return "[拒绝] 结构化计划已经存在；请由 Orchestrator 使用计划维护工具调整"

        # 所有条目校验通过后再一次性写入，避免半份计划被持久化。
        mission.plan_items.extend(normalized)
        _commit(
            mission,
            store,
            event_callback,
            "brain",
            "plan_batch_submitted",
            items=normalized,
            item_count=len(normalized),
        )
        return f"[已提交] 批量登记 {len(normalized)} 项结构化计划"

    return AllowedFunctionTool(SubmitPlan, is_concurrency_safe=False)


def create_update_plan_tool(
    mission: MissionState,
    store: MissionStore,
    event_callback: Callable[[str, dict[str, Any]], None] | None = None,
) -> AllowedFunctionTool:
    """创建 UpdatePlan 工具：修改条目内容/阶段，或标记条目状态。"""

    def UpdatePlan(
        id: str,
        content: str = "",
        phase: str = "",
        status: str = "",
        evidence: str = "",
    ) -> str:
        """修改计划条目内容/阶段归属，或标记条目状态。

        Args:
            id: 目标条目 id（如 p2）。
            content: 新的条目描述（可选）。
            phase: 新的阶段归属（可选）。
            status: 目标状态：pending/in_progress/completed/failed/skipped（可选）。
            evidence: 标记 completed 时必填的工具证据摘要。
        """
        target = _find_item(mission.plan_items, id.strip())
        if target is None:
            return f"[拒绝] 未找到计划条目: {id or '(空)'}"
        if not (content.strip() or phase or status or evidence.strip()):
            return "[拒绝] 至少提供 content/phase/status/evidence 之一"
        phases = allowed_plan_phases(mission)
        if phase and phase not in phases:
            return f"[拒绝] 非法 phase: {phase}，可选: {sorted(phases)}"
        if status and status not in PLAN_STATUSES:
            return f"[拒绝] 非法 status: {status}，可选: {sorted(PLAN_STATUSES)}"
        # 防伪造闸门：标完成必须附工具证据
        if status == "completed" and not evidence.strip():
            return "[拒绝] 标记 completed 必须在 evidence 中写明工具证据摘要"

        if content.strip():
            target["content"] = content.strip()
        if phase:
            target["phase"] = phase
        if status:
            target["status"] = status
        if evidence.strip():
            target["evidence"] = evidence.strip()
        _commit(
            mission, store, event_callback,
            "Orchestrator", "plan_item_updated",
            item_id=id, status=target["status"], evidence=target.get("evidence", ""),
        )
        return f"[已更新] {id}: status={target['status']}, phase={target['phase']}"

    return AllowedFunctionTool(UpdatePlan, is_concurrency_safe=False)


def create_delete_plan_tool(
    mission: MissionState,
    store: MissionStore,
    event_callback: Callable[[str, dict[str, Any]], None] | None = None,
) -> AllowedFunctionTool:
    """创建 DeletePlan 工具：删除指定计划条目。"""

    def DeletePlan(id: str) -> str:
        """删除指定计划条目。

        Args:
            id: 目标条目 id（如 p2）。
        """
        items = mission.plan_items
        target = _find_item(items, id.strip())
        if target is None:
            return f"[拒绝] 未找到计划条目: {id or '(空)'}"
        items.remove(target)
        _commit(
            mission, store, event_callback,
            "Orchestrator", "plan_item_deleted", item=target,
        )
        return f"[已删除] {id}（计划剩余 {len(items)} 项）"

    return AllowedFunctionTool(DeletePlan, is_concurrency_safe=False)


def create_list_plan_tool(
    mission: MissionState,
    store: MissionStore | None = None,
    event_callback: Callable[[str, dict[str, Any]], None] | None = None,
) -> AllowedFunctionTool:
    """创建 ListPlan 工具：查看当前作战计划清单（只读）。"""

    def ListPlan() -> list[dict]:
        """查看当前作战计划清单（全量条目：id/content/phase/status/evidence/origin）。"""
        return mission.plan_items

    return AllowedFunctionTool(ListPlan, is_read_only=True)
