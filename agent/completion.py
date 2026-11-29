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


def ir_completion_gate(mission: Any, success: bool) -> str | None:
    """IR 收尾闸门：success=True 需 ≥3 步时间线 + ≥1 条 IOC 事实。"""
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
