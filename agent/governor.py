"""派工前置条件（governor）：把"能不能派"从提示词搬进代码。

现状是 ORCHESTRATOR.md 里 46 行纪律，模型只能靠自觉遵守——跳步、越权、对终态
任务继续派工，全靠事后审计才发现。能机检的规则应该直接拦在工具入口：

- 任务已终态：任何派工都无意义
- objective 为空/过长：专家拿不到自包含任务，必然空转
- 未知角色：应返回可用清单而不是让模型反复试错
- 利用类动作未审批：`exploitation_approved` 是硬闸门，不能等 dispatch 内部兜底

这里只做纯判断，不碰 MissionState（不改状态、不写审计），因此可以在任何一层
复用，也容易单测。
"""
from __future__ import annotations

from typing import Any, Iterable

TERMINAL_PHASES = frozenset({"completed", "failed", "cancelled"})

# 需要人工审批才能进入的角色/动作
APPROVAL_REQUIRED_ROLES = frozenset({"attack"})

MAX_OBJECTIVE_CHARS = 4000


def _phase_value(mission: Any) -> str:
    phase = getattr(mission, "phase", "")
    return str(getattr(phase, "value", phase) or "")


def check_dispatch(
    mission: Any,
    role: str,
    objective: str,
    *,
    available_roles: Iterable[str],
) -> str | None:
    """派工前置校验。返回拒绝话术；None 表示放行。

    Args:
        available_roles: 当前调度器实际可派的角色（不同模式不同）
    """
    names = {str(item).strip().lower() for item in available_roles}
    key = str(role or "").strip().lower()

    if _phase_value(mission) in TERMINAL_PHASES:
        return (
            "[拒绝派工] 任务已处于终态，不能继续派遣专家。"
            "如需继续推进，请让操作员在控制台发送新指令以重开任务。"
        )
    if not str(objective or "").strip():
        return "objective 不能为空：请给出一句自包含的聚焦任务描述。"
    if len(str(objective)) > MAX_OBJECTIVE_CHARS:
        return (
            f"objective 过长（{len(str(objective))} 字符，上限 "
            f"{MAX_OBJECTIVE_CHARS}）：请收窄到一句话。"
        )
    if names and key not in names:
        return (
            f"未知角色 {key!r}。当前可派：{', '.join(sorted(names))}。"
        )
    if key in APPROVAL_REQUIRED_ROLES and not bool(
        getattr(mission, "exploitation_approved", False)
    ):
        return (
            "[拒绝派工] 利用类动作尚未获得人工审批。请先调用 "
            "request_exploitation_approval；批准后本轮派工会自动放行。"
        )
    return None


def check_plan_item(mission: Any, plan_item_id: str) -> str | None:
    """派工若绑定计划项，计划项必须存在且未完成。返回拒绝话术或 None。"""
    key = str(plan_item_id or "").strip()
    if not key:
        return None
    items = getattr(mission, "plan_items", None) or []
    item = next(
        (entry for entry in items if str(entry.get("id")) == key),
        None,
    )
    if item is None:
        available = ", ".join(str(entry.get("id")) for entry in items[:8]) or "无"
        return (
            f"[拒绝派工] 计划项 {key!r} 不存在。当前计划项：{available}。"
            "请用 ListPlan 核对，或改派不绑定计划项的探索动作。"
        )
    if str(item.get("status") or "") == "completed":
        return (
            f"[拒绝派工] 计划项 {key} 已完成，不能重复派工。"
            "如需继续同类工作，请先 AddPlan 新建条目。"
        )
    return None
