"""收尾闸门集合：IR / 等保 / 验证闭环。

标准模式（Orchestrator）与快速模式（Captain）共用同一套机序判据，避免
“快速模式没闸门”的历史漏洞。每个 gate 返回 None 放行，否则返回拒绝文案。
"""
from __future__ import annotations

from typing import Any

from agent.verification import verification_completion_gate


def mlps_completion_gate(mission: Any, success: bool) -> str | None:
    """等保测评收尾闸门：success 需 ≥10 条测评单元判定 + 资产台账非空。"""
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


# 任务目标里出现这些词，说明操作员要求"实际处置/加固"，而不只是"给建议"
_REMEDIATION_KEYWORDS = (
    "清除", "删除", "根除", "隔离", "封禁", "加固", "修复", "打补丁",
    "补丁", "整改", "处置", "移除后门", "kill", "清除后门",
)
# 「输出处置建议 / 给出加固建议 / 修复建议」是**出报告**，不是要求动手。
# 默认 IR 目标就写成「…输出处置建议」，若不排除，所有未写 goal 的 IR 任务都
# 会因 remediation_required=True 而永远无法以 success=true 收尾。
_ADVICE_ONLY_PHRASES = (
    "处置建议", "加固建议", "修复建议", "整改建议", "建议处置", "处置方案建议",
    "输出建议", "给出建议", "建议清单", "处置清单",
)


def goal_requires_remediation(goal: str) -> bool:
    """判断任务目标是否明确要求执行处置（而不只是给出建议）。

    先剔除"建议/方案"一类只出报告的措辞，再匹配动作关键词。
    """
    text = str(goal or "").lower()
    scrubbed = text
    for phrase in _ADVICE_ONLY_PHRASES:
        scrubbed = scrubbed.replace(phrase, "")
    return any(word in scrubbed for word in _REMEDIATION_KEYWORDS)


def _successful_containment_actions(mission: Any) -> list[dict[str, Any]]:
    """已成功执行（返回码 0）且复测通过的处置动作。

    网络目标（远程主机）只认在目标主机执行的记录：本机执行的
    ``rm -f``/``test ! -e`` 会在灵枢宿主机上"成功"，不能算完成处置。
    """
    actions = list(getattr(mission, "containment_actions", None) or [])
    target_kind = str(
        (getattr(mission, "target_spec", None) or {}).get("kind") or "",
    )
    require_remote = target_kind == "network"
    successful: list[dict[str, Any]] = []
    for action in actions:
        if not isinstance(action, dict):
            continue
        if require_remote and not action.get("remote"):
            continue
        result = action.get("result") or {}
        returncode = result.get("returncode")
        if returncode not in (0, None):
            continue
        verification = action.get("verification") or {}
        # 未登记复测视为"未证实"；只有明确 passed 才算有效处置
        if verification.get("passed") is True:
            successful.append(action)
    return successful


def ir_completion_gate(mission: Any, success: bool) -> str | None:
    """IR 收尾闸门。

    success=True 需要：
    1. 时间线 ≥3 步（attack_chain + findings 合计——纯蓝队路线不经过
       dispatch_attack，此前永远攒不够 attack_chain，这是结构性缺陷）；
    2. ≥1 条 IOC 事实；
    3. 若任务目标明确要求处置（清除/加固/修复…），还需至少一条
       **执行成功且复测通过** 的处置动作记录。
    """
    if not success or mission.mission_mode != "incident_response":
        return None
    has_ioc = any(
        str(fact.category or "") == "ioc" for fact in mission.facts)
    timeline_steps = len(mission.attack_chain or []) + len(mission.findings or [])
    remediation_required = goal_requires_remediation(getattr(mission, "goal", "") or "")
    remediation_actions = _successful_containment_actions(mission)

    missing: list[str] = []
    if timeline_steps < 3:
        missing.append(
            f"事件时间线仅 {timeline_steps} 条（需 ≥3：入口→动作→影响，"
            "attack_chain 与 findings 合计）")
    if not has_ioc:
        missing.append("尚无 IOC 事实（需在报告中给出攻击者 IP/域名/样本哈希）")
    if remediation_required and not remediation_actions:
        missing.append(
            "任务目标要求实际处置/加固，但没有任何『执行成功且复测通过』的处置动作"
            "（需创建任务时勾选「授权处置」，再调用 contain_apply 执行）")
    if not missing:
        return None
    return (
        "[IR 判据未满足] 应急响应任务以成功收尾需要：\n- "
        + "\n- ".join(missing)
        + "\n请继续补全研判或执行处置（可再派专家分析日志/样本），"
        "或改用 success=false 记录未完成结论。"
    )


def completion_gate(mission: Any, success: bool) -> str | None:
    """按顺序执行全部闸门：IR → 等保 → 验证闭环。"""
    for gate in (
        ir_completion_gate,
        mlps_completion_gate,
        verification_completion_gate,
    ):
        message = gate(mission, success)
        if message is not None:
            return message
    return None
