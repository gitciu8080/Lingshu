"""专家报告 → 证据链的确定性登记（标准/快速模式共用）。

专家报告是本系统最主要的一手材料，但"登记成什么"此前是两套实现：标准模式
每份报告都落 Evidence / Facts / Assets / Finding / Attempt / Checkpoint，
快速模式只登记 flag 候选（`agent/Captain.py`）。结果是 fast 任务虽然有哈希
事件链，却无法按证据回溯"谁在什么时候得出了什么"。

这里只做与模式无关的那部分：证据本体 + 确定性抽取 + 发现 + 检查点。
角色专属语义（IR 判定行、攻击链）仍留在各自调度器里；但 PoC 验证块
与 IR 的 IOC 抽取必须在这里统一——快速模式的专家报告也要能进入验证闭环，
纯蓝队 IR 路线（不经过 dispatch_attack）也要能攒出 IOC 事实。
"""
from __future__ import annotations

from typing import Any

from agent.categorize import (
    extract_assets,
    extract_endpoints,
    extract_iocs,
    extract_recon_signals,
    extract_verify_block,
)


def _register_ir_iocs(
    mission: Any,
    *,
    source: str,
    report: str,
    evidence_id: str,
    scope_registry: Any = None,
) -> int:
    """应急响应：从报告确定性提取 IOC 为独立事实，返回新增条数。

    为什么放在这里（2026-12-15 修复）：IOC 抽取此前只写在
    ``Orchestrator.dispatch_attack`` 里，而纯蓝队 IR 路线（Recon →
    Hunt/Detect 取证 → 处置）**从不经过 dispatch_attack**，导致
    ``ir_completion_gate`` 的「≥1 条 IOC 事实」判据永远无法满足，
    任务只能以 failed 收尾。

    实测案例：会话 44e1d887（WordPress 失陷处置，57 次 scoped_shell +
    4 次 contain_apply）facts 里全是 Recon 的 DEX 题型信号，IOC 为 0，
    闸门直接判失败。

    攻击者 IP 只登记为**观测对象**（供处置引用），绝不并入授权出网集合
    ——主动扫描攻击者基础设施仍被拦住。
    """
    if not report or not evidence_id:
        return 0
    iocs = extract_iocs(report, allow_private=True)
    if not iocs:
        return 0
    added = 0
    for ioc in iocs[:10]:
        mission.add_fact(
            f"IOC[{ioc['type']}]: {ioc['value']}",
            source,
            [evidence_id],
            category="ioc",
            confidence=0.75,
        )
        added += 1
        if scope_registry is not None and ioc.get("type") == "ip":
            note = scope_registry.register_observer(
                ioc["value"],
                role="attacker-infra",
                evidence=f"IR IOC 抽取: {ioc['value']}",
                source=source,
            )
            # 持久化元数据：registry 只活到进程结束，mission.observers
            # 才能让重启后的处置引用与 UI 看到角色/证据/首末次时间。
            mission.add_observer(
                ioc["value"],
                role="attacker-infra",
                evidence=f"IR IOC 抽取: {ioc['value']}",
                source=source,
            )
            if note.startswith("[登记]"):
                mission.record(
                    "Orchestrator", "attacker_infra_registered",
                    ip=ioc["value"], role="attacker-infra",
                )
    return added


def register_expert_report(
    mission: Any,
    store: Any,
    *,
    source: str,
    kind: str,
    report: str,
    category: str = "",
    confidence: float = 0.8,
    finding_label: str = "",
    extract_signal_facts: bool = False,
    extract_asset_records: bool = False,
    extract_endpoint_records: bool = False,
    default_host: str = "",
    checkpoint_reason: str = "",
    scope_registry: Any = None,
    save: bool = True,
) -> dict[str, Any]:
    """登记一份专家报告，返回 ``{evidence_id, facts_added, assets_added}``。

    Args:
        source: 证据来源（专家名或 ``fast:<role>`` 这类调度器标记）。
        kind: 证据类型（``recon_report`` / ``expert_report`` / ``attack_report``）。
        report: 报告全文；空串不登记（避免空报告共享同一指纹）。
        extract_signal_facts: 从报告中确定性抽取题型信号为事实。
        extract_asset_records: 从报告中确定性抽取 host/port 入资产台账。
        finding_label: 非空时同时写入 findings 时间线。
        checkpoint_reason: 非空时写一次原子检查点（崩溃恢复用）。
        scope_registry: 提供时把 IR 攻击者 IP 登记为观测对象。
        save: 是否立即持久化（批量场景由调用方统一保存）。
    """
    text = str(report or "")
    if not text.strip():
        return {"evidence_id": "", "facts_added": 0, "assets_added": 0}

    evidence = mission.add_evidence(
        source, kind, text, category=category, confidence=confidence,
    )
    # 验证闭环：报告带 ```verify``` 块时登记待重放；标准/快速模式统一在这里
    # 抽取，保证 expert_report 也能参与 verified 判定。
    verify_block = extract_verify_block(text)
    if verify_block is not None and evidence.verification is None:
        evidence.verification = verify_block
        mission.record(
            "Orchestrator", "finding_poc_registered",
            evidence_id=evidence.id,
            expected_fingerprint=verify_block["expected_fingerprint"],
        )

    facts_before = len(mission.facts)
    is_ir = str(getattr(mission, "mission_mode", "") or "") == "incident_response"
    # 应急响应：IOC 抽取统一在这里做（不依赖 dispatch_attack）。
    # 纯蓝队 IR 路线从不经过攻击路径，此前永远攒不出 IOC 事实。
    if is_ir:
        _register_ir_iocs(
            mission,
            source=source,
            report=text,
            evidence_id=evidence.id,
            scope_registry=scope_registry,
        )
    # 题型信号只用于 CTF/渗透的题型分类；IR 没有"题型"概念，
    # 抽取只会往 facts 里塞 "Recon 工具输出确认文件类型信号：DEX"
    # 这类噪音（实测会话 44e1d887 的 facts 全是这个）。
    if extract_signal_facts and not is_ir:
        for signal in extract_recon_signals([text]):
            mission.add_fact(
                signal.content,
                source,
                [evidence.id],
                category=signal.category,
                confidence=signal.confidence,
            )

    assets_before = len(mission.assets)
    if extract_asset_records:
        for asset in extract_assets([text]):
            mission.add_asset(
                asset["host"],
                asset.get("port"),
                asset.get("service", ""),
                source=source,
                evidence_ids=[evidence.id],
                confidence=0.85,
            )

    if extract_endpoint_records:
        for endpoint in extract_endpoints([text], default_host=default_host):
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
                evidence_ids=[evidence.id],
            )

    if finding_label:
        mission.add_finding(finding_label, text, evidence_id=evidence.id)
    if checkpoint_reason:
        store.checkpoint(mission, checkpoint_reason)
    if save:
        store.save(mission)

    return {
        "evidence_id": evidence.id,
        "facts_added": len(mission.facts) - facts_before,
        "assets_added": len(mission.assets) - assets_before,
    }
