"""处置工具工厂：标准模式（Orchestrator）与快速模式（Captain）共用。

处置工具原本内联在 `create_orchestrator_agent` 的闭包里，快速模式拿不到——
而 IR 收尾闸门对「目标要求清除/加固」的任务强制要求一条复测通过的处置动作，
于是 fast+IR 必然无法成功收尾。抽成工厂后两种模式行为完全一致。

安全边界不变：
- 授权只看创建任务时确认的 `mission.containment_approved`（或进程级同意）；
- 网络目标必须有目标 SSH 凭据，否则拒绝（避免本机假执行）；
- 封禁类动作只对授权范围内或已登记观测对象生效；
- 每个动作登记回滚 + 自动只读复测，结果写入 `containment_actions`。
"""
from __future__ import annotations

from typing import Any, Callable

from core.TaskState import Phase, _ALLOWED_TRANSITIONS
from Tools import Containment as _containment
from Tools.tooling import AllowedFunctionTool


def _remote_target(mission: Any) -> Any:
    """任务里配置了目标 SSH 凭据就走远程处置，否则本机执行。"""
    try:
        return _containment.remote_from_mission(mission)
    except _containment.ContainmentError:
        raise
    except Exception:  # noqa: BLE001 - 凭据字段异常按"无远程"处理
        return None


def _network_without_remote(mission: Any, remote: Any) -> bool:
    """网络目标却没有远程凭据：本机执行会"假成功"，必须拒绝。"""
    target_kind = str((getattr(mission, "target_spec", None) or {}).get("kind") or "")
    return remote is None and target_kind == "network"


def create_containment_tools(
    *,
    mission: Any,
    store: Any,
    scope_registry: Any = None,
    event_callback: Callable[..., None] | None = None,
) -> list[AllowedFunctionTool]:
    """装配 contain_preview / contain_apply / contain_revert 三个工具。"""

    def shared_kwargs() -> dict[str, Any]:
        remote = _remote_target(mission)
        return {"remote": remote} if remote is not None else {}

    async def contain_preview(
        kind: str,
        target: str,
        patch_content: str = "",
        file_mode: str = "",
        backup_path: str = "",
        expect_sha256: str = "",
    ) -> str:
        """预览一个处置动作：返回将执行的命令、回滚命令、复测命令与可逆性（不执行）。

        Args:
            kind: block_ip / unblock_ip / quarantine_file / restore_file / kill_process
                / remove_file / restore_from_backup / remove_persistence
                / patch_config / chmod_file / restart_service
            target: IP 地址、绝对文件路径、PID 或服务名
            patch_content: 仅 patch_config 使用——写入文件的完整新内容
            file_mode: 仅 chmod_file 使用——权限位（如 600 / 644 / 0755）
            backup_path: 仅 restore_from_backup 使用——remove_file 返回的备份路径
            expect_sha256: 仅 restore_from_backup 使用——期望哈希（可选，用于校验）
        """
        try:
            plan = _containment.preview(
                kind, target,
                patch_content=patch_content, file_mode=file_mode,
                backup_path=backup_path, expect_sha256=expect_sha256,
                **shared_kwargs(),
            )
        except _containment.ContainmentError as exc:
            return f"[处置预览失败] {exc}"
        lines = [
            f"[处置预览] {plan['summary']}",
            f"- 目标：{plan['target']}",
            f"- 执行位置：{'目标主机（SSH）' if plan.get('remote') else '本机'}",
            f"- 将执行：{plan['command']}",
            f"- 回滚命令：{plan['rollback'] or '（无，不可逆）'}",
            f"- 复测命令：{plan['verify_command'] or '（未定义）'}",
            f"- 可逆：{'是' if plan['reversible'] else '否'}",
        ]
        if plan.get("note"):
            lines.append(f"- 说明：{plan.get('note')}")
        target_kind = str((mission.target_spec or {}).get("kind") or "")
        if target_kind == "network" and not plan.get("remote"):
            lines.append(
                "- ⚠ 未配置目标 SSH 凭据：网络目标必须远程执行，"
                "contain_apply 将被拒绝（请重跑任务并填写 SSH 凭据）",
            )
        lines.append(
            "执行需要创建任务时勾选「授权处置」（应急响应默认开启）；"
            "未授权时 contain_apply 会被拒绝。"
        )
        return "\n".join(lines)

    async def contain_apply(
        kind: str,
        target: str,
        patch_content: str = "",
        file_mode: str = "",
        backup_path: str = "",
        expect_sha256: str = "",
    ) -> str:
        """执行一个已预览的处置动作；需要创建任务时已授权处置。执行后自动只读复测。

        Args:
            kind: 与 contain_preview 相同
            target: 与 contain_preview 相同
            patch_content: 仅 patch_config 使用
            file_mode: 仅 chmod_file 使用
            backup_path / expect_sha256: 仅 restore_from_backup 使用
        """
        try:
            remote = _remote_target(mission)
            plan = _containment.build_plan(
                kind, target,
                patch_content=patch_content, file_mode=file_mode,
                backup_path=backup_path, expect_sha256=expect_sha256,
                remote=remote,
            )
        except _containment.ContainmentError as exc:
            return f"[处置被拒] {exc}"

        # 封禁类动作只对"授权范围内"或"已登记的攻击者基础设施"生效，
        # 防止模型拿任意公网 IP 去改防火墙。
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

        # 处置授权只在创建任务时确认（IR 默认开启）。运行中不再弹审批：
        # 未授权时明确拒绝，并要求重跑任务时勾选「授权处置」。
        consent = (
            bool(mission.containment_approved)
            or _containment.has_consent(mission.session_id)
        )
        if not consent:
            mission.record(
                "Orchestrator", "containment_denied_not_authorized",
                kind=plan.kind, target=plan.target,
            )
            store.save(mission)
            return (
                "[处置被拒] 本任务创建时未授权处置（containment_approved=false）。"
                "处置授权只在创建/重跑任务时确认，运行中无法补授权。"
                "请重跑任务并勾选「授权处置」后继续。"
            )

        # 网络目标是远程主机：没有 SSH 凭据时禁止本机执行——
        # 否则 rm/test ! -e 会在灵枢宿主机上"成功"，造成假处置。
        if _network_without_remote(mission, remote):
            return (
                f"[处置被拒] 任务目标是远程主机 {mission.target}，但未配置目标 SSH 凭据："
                "处置动作必须在目标主机执行。请在创建/重跑任务时填写「目标 SSH 凭据」"
                "（用户名 + 密码或私钥），或改以文件/目录为目标做本机取证处置。"
            )
        result = await _containment.execute_plan(plan, approved=True, remote=remote)

        verification = result.get("verification") or {}
        verified = bool(verification.get("passed"))
        mission.containment_actions.append({
            "kind": plan.kind,
            "target": plan.target,
            "command": plan.command,
            "rollback": plan.rollback,
            "reversible": plan.reversible,
            "remote": bool(plan.remote),
            "backup_path": plan.backup_path,
            "verify_command": plan.verify_command,
            "verification": verification or None,
            "result": result,
        })
        mission.record(
            "Orchestrator", "containment_applied",
            kind=plan.kind, target=plan.target,
            returncode=result.get("returncode"),
            remote=bool(plan.remote), verified=verified,
        )
        # 处置证据驱动的阶段推进：执行成功且复测通过才前进一级
        # （遏制→根除→恢复逐条推进，避免一个动作直接跳到恢复）。
        advanced: list[str] = []
        if verified and result.get("returncode") == 0:
            next_phase = {
                Phase.IR_IDENTIFICATION: (Phase.IR_CONTAINMENT, "遏制"),
                Phase.IR_CONTAINMENT: (Phase.IR_ERADICATION, "根除"),
                Phase.IR_ERADICATION: (Phase.IR_RECOVERY, "恢复"),
            }.get(mission.phase)
            if next_phase and next_phase[0] in _ALLOWED_TRANSITIONS.get(
                mission.phase, set(),
            ):
                mission.transition(
                    next_phase[0],
                    f"处置动作已执行并复测通过: {plan.kind}（{next_phase[1]}）",
                )
                advanced.append(next_phase[1])
        store.checkpoint(mission, "containment_applied")
        lines = [
            f"[处置已执行] {plan.kind} → {plan.target}",
            f"执行位置：{'目标主机（SSH）' if plan.remote else '本机'}",
            f"命令：{plan.command}",
            f"返回码：{result.get('returncode')}",
        ]
        if verification:
            lines.append(
                f"复测：{'通过' if verified else '未通过'}"
                f"（{verification.get('command') or '—'}）"
            )
            if verification.get("output"):
                lines.append(f"复测输出：{str(verification['output'])[:300]}")
        if plan.backup_path:
            lines.append(f"备份：{plan.backup_path}（可用 restore_from_backup 还原）")
        if advanced:
            lines.append(f"阶段推进：{' → '.join(advanced)}")
        if plan.rollback:
            lines.append(f"回滚：contain_revert（或 {plan.rollback}）")
        return "\n".join(lines)

    async def contain_revert(kind: str, target: str) -> str:
        """回滚最近一次同类处置动作（按记录顺序倒序查找）。

        Args:
            kind: 与 contain_preview 相同
            target: 与 contain_preview 相同
        """
        approved = bool(mission.containment_approved) or _containment.has_consent(
            mission.session_id,
        )
        if not approved:
            return (
                "[处置回滚被拒] 回滚同样会改目标状态，需要创建任务时授权处置。"
                "请重跑任务并勾选「授权处置」。"
            )
        for record in reversed(mission.containment_actions):
            if record.get("kind") != kind or record.get("target") != target:
                continue
            rollback = str(record.get("rollback") or "")
            if not rollback:
                return "[处置回滚失败] 该动作没有回滚命令（不可逆）。"
            try:
                remote = _remote_target(mission)
            except _containment.ContainmentError as exc:
                return f"[处置回滚被拒] {exc}"
            command = remote.wrap(rollback) if remote is not None else rollback
            result = await _containment.run_command(
                command, env_extra=(remote.env() if remote is not None else None),
            )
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

    return [
        AllowedFunctionTool(contain_preview, is_concurrency_safe=False),
        AllowedFunctionTool(contain_apply, is_concurrency_safe=False),
        AllowedFunctionTool(contain_revert, is_concurrency_safe=False),
    ]
