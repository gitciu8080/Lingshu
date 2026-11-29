"""验证闭环：独立重放 PoC，并把“已验证”变成成功收尾的硬条件。

历史问题：验证只在 `complete_mission` 里做，而且不阻断收尾——重放失败只把
Evidence.confidence 降到 0.5，`mission.success` 仍由模型传入的布尔值决定。
这里把两件事分开：

- ``verify_findings``：执行重放，写 verified/failed/skipped/unverified；
- ``verification_completion_gate``：success=True 时要求至少一条 verified
  发现（CTF 可用 flag 代替），否则拒绝收尾并返回补充指引。

快速模式与标准模式共用同一实现；IR/等保保留各自的机序闸门（见
``agent/completion.py``）。
"""
from __future__ import annotations

import asyncio
import re
from datetime import datetime
from typing import Any, Awaitable, Callable

from agent.categorize import verify_output_matches

# 参与验证闭环的证据类型：标准 Attack 报告 + 快速模式专家报告。
# expert_report 只有在带 verify 块时才进入（见 `_should_consider`），避免
# hunt/detect 的普通报告全被标成 unverified。
VERIFIABLE_KINDS = frozenset({"attack_report", "expert_report"})
_GLOBAL_BUDGET_SECONDS = 120.0
_MAX_PARALLEL_HOSTS = 3


def _bucket_key(command: str) -> str:
    """按命令中的目标 host 分桶：同 host 串行，跨 host 并发。"""
    match = re.search(
        r"\d{1,3}(?:\.\d{1,3}){3}|[a-zA-Z][\w.-]+\.[a-zA-Z]{2,}",
        command,
    )
    return match.group(0) if match else "default"


def _should_consider(evidence: Any) -> bool:
    if evidence.kind not in VERIFIABLE_KINDS:
        return False
    if evidence.kind == "attack_report":
        return evidence.confidence >= 0.8
    # expert_report：只有登记过 verify 块才验证；没有块的不标 unverified。
    return evidence.verification is not None


def verified_findings(mission: Any) -> list[Any]:
    """返回独立重放通过的 Evidence（attack_report / expert_report）。"""
    return [
        evidence for evidence in mission.evidence_records
        if evidence.kind in VERIFIABLE_KINDS
        and (evidence.verification or {}).get("status") == "verified"
    ]


async def verify_findings(
    mission: Any,
    verification_runner: Callable[[str], Awaitable[dict]] | None,
) -> str:
    """重放已登记 PoC；返回追加到 summary 的验证说明（无可重放项时为空串）。

    执行策略保持既有约定：按命令 host 分桶，同 host 串行（PoC 可能有状态
    副作用），跨 host 并发上限 3；全局预算 120s，超预算剩余项标 skipped。
    """
    stats = {"verified": 0, "failed": 0, "skipped": 0, "unverified": 0}

    def _process(evidence: Any, outcome: dict) -> None:
        verification = evidence.verification or {}
        expected_lines = verification.get("expected_lines") or []
        passed = (
            not outcome.get("error")
            and not outcome.get("timed_out")
            and outcome.get("returncode") == 0
            and verify_output_matches(outcome.get("stdout") or "", expected_lines)
        )
        verification["status"] = "verified" if passed else "failed"
        verification["verified_at"] = datetime.now().isoformat(timespec="seconds")
        if not expected_lines:
            verification["detail"] = "verify 块缺少 expected 行，无法证明漏洞存在"
        else:
            verification["detail"] = (
                f"rc={outcome.get('returncode')} "
                f"stdout_tail={str(outcome.get('stdout') or '')[-200:]!r}"
            )[:400]
        evidence.verification = verification
        if passed:
            stats["verified"] += 1
            mission.record("Orchestrator", "finding_verification_passed", **{
                "evidence_id": evidence.id,
                "expected_fingerprint": verification.get("expected_fingerprint"),
            })
        else:
            stats["failed"] += 1
            evidence.confidence = min(evidence.confidence, 0.5)
            reason = (
                "verify 块缺少 expected 行"
                if not expected_lines
                else (
                    outcome.get("error")
                    or ("timeout" if outcome.get("timed_out")
                        else f"rc={outcome.get('returncode')} 或期望输出未复现")
                )
            )
            mission.record("Orchestrator", "finding_verification_failed", **{
                "evidence_id": evidence.id, "reason": reason,
            })

    buckets: dict[str, list[Any]] = {}
    for evidence in mission.evidence_records:
        if not _should_consider(evidence):
            continue
        verification = evidence.verification
        if verification is None:
            evidence.verification = {"status": "unverified"}
            stats["unverified"] += 1
            continue
        if verification.get("status") != "unverified":
            status = verification.get("status", "skipped")
            stats[status] = stats.get(status, 0) + 1
            continue
        command = str(verification.get("replay_command") or "")
        if not command or verification_runner is None:
            verification["status"] = "skipped"
            stats["skipped"] += 1
            continue
        buckets.setdefault(_bucket_key(command), []).append(evidence)

    if buckets:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + _GLOBAL_BUDGET_SECONDS
        sem = asyncio.Semaphore(_MAX_PARALLEL_HOSTS)

        async def _run_bucket(items: list[Any]) -> None:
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

        await asyncio.gather(*(_run_bucket(items) for items in buckets.values()))

    if stats["verified"] + stats["failed"] == 0:
        return ""
    return (
        f"\n\n[验证器] 独立重放 PoC：verified={stats['verified']} "
        f"failed={stats['failed']}（skipped={stats['skipped']}，"
        f"无 PoC unverified={stats['unverified']}）。"
        "验证失败或缺少 expected 的发现 confidence 已降至 ≤0.5；"
        "success=True 需要至少一条 verified 发现（CTF 可用 flag）。"
    )


def verification_completion_gate(mission: Any, success: bool) -> str | None:
    """success=True 的验证闸门：无 verified 发现（且 CTF 无 flag）即拒绝。"""
    if not success:
        return None
    mode = str(getattr(mission, "mission_mode", "") or "")
    if mode in {"incident_response", "mlps"}:
        return None            # 各自机序闸门负责
    verified = verified_findings(mission)
    if mode == "ctf":
        if str(getattr(mission, "flag", "") or "").strip() or verified:
            return None
        return (
            "[验证判据未满足] CTF 以成功收尾需要有效 flag，或至少一条独立重放"
            "通过的 PoC。\n请提交 flag，或让 Attack 在报告中附 ```verify``` 块"
            "（含 expected）后重试；未验证结论请用 success=false 收尾。"
        )
    if mode in {"authorized_pentest", "hybrid_taskbook"}:
        if verified:
            return None
        candidates = [
            evidence for evidence in mission.evidence_records
            if evidence.kind in VERIFIABLE_KINDS
            and (evidence.verification or {}).get("status") in {
                "unverified", "failed", "skipped",
            }
        ]
        return (
            "[验证判据未满足] 授权渗透/混合任务书以成功收尾需要至少一条独立"
            f"重放通过的漏洞证据。\n当前：已验证 0 条；未通过/未验证 "
            f"{len(candidates)} 条。\n请让 Attack 为已验证发现补 ```verify``` 块"
            "（含 expected）并重放通过，或以 success=false 记录未验证结论。"
        )
    return None


# ── 报告渲染（确定性，不依赖 Summary 模型自觉）────────────────

_VERIFICATION_LABELS = {
    "verified": "已验证",
    "failed": "验证失败",
    "skipped": "未重放",
    "unverified": "未验证",
}


def verification_report_section(mission: Any, *, limit: int = 20) -> str:
    """生成追加到报告末尾的“验证闭环”小节；无相关证据时返回空串。"""
    records = [
        evidence for evidence in mission.evidence_records
        if evidence.kind == "attack_report"
        or (evidence.kind == "expert_report" and evidence.verification is not None)
    ]
    if not records:
        return ""
    counts = {"verified": 0, "failed": 0, "skipped": 0, "unverified": 0}
    for evidence in records:
        status = (evidence.verification or {}).get("status") or "unverified"
        counts[status] = counts.get(status, 0) + 1
    lines = [
        "## 验证闭环（系统生成）",
        f"- 已验证 {counts['verified']} 项 · 验证失败 {counts['failed']} 项 · "
        f"未验证/未重放 {counts['unverified'] + counts['skipped']} 项",
        "- 只有“已验证”条目才能作为成功结论；其余均为待复核发现。",
    ]
    for evidence in records[:limit]:
        status = (evidence.verification or {}).get("status") or "unverified"
        label = _VERIFICATION_LABELS.get(status, status)
        summary = str(evidence.summary or "").replace("\n", " ")[:100]
        lines.append(f"- `{evidence.id}` [{label}] {evidence.source}: {summary}")
    if len(records) > limit:
        lines.append(f"- ……其余 {len(records) - limit} 条见证据台账")
    return "\n".join(lines)
