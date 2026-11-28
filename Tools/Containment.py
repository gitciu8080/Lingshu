"""处置通道（containment）：蓝队从"只能看"到"能动手"的唯一入口。

设计约束——它必须比 scoped_shell 更严，而不是更松：

1. **动作目录封闭**：只允许目录内的几种动作，参数经过类型校验后拼装命令。
   不接受自由文本命令，模型无法用它执行任意 shell。
2. **同意权在操作员侧**：`mission.containment_approved` 只能由操作员经
   `POST /api/session/{id}/containment-consent` 置位，Agent 没有任何工具能写它。
   模型最多只能预览（preview）和申请。
3. **每个动作自带回滚**：执行前把回滚命令一起登记进 MissionState，回滚同样
   走审计链。不可逆动作（杀进程）明确标注无回滚并拒绝自动执行。
4. **与出网边界分离**：处置动作本身就要改本机防火墙/文件系统，所以不能走
   scoped_shell（那里的破坏性拦截是对的）。这里是独立通道，只跑目录内的命令。
"""
from __future__ import annotations

import asyncio
import ipaddress
import shlex
from dataclasses import dataclass, field
from typing import Any, Callable

DEFAULT_TIMEOUT = 30


@dataclass(frozen=True)
class ContainmentAction:
    """一个可执行的处置动作定义。"""

    kind: str
    summary: str
    reversible: bool


ACTIONS: dict[str, ContainmentAction] = {
    "block_ip": ContainmentAction("block_ip", "在本机 INPUT 链封禁来源 IP", True),
    "unblock_ip": ContainmentAction("unblock_ip", "解除本机 INPUT 链的封禁", True),
    "quarantine_file": ContainmentAction("quarantine_file", "把样本移动到隔离目录", True),
    "restore_file": ContainmentAction("restore_file", "把隔离样本移回原位", True),
    "kill_process": ContainmentAction(
        "kill_process", "终止恶意进程（不可逆，不提供自动回滚）", False,
    ),
}


class ContainmentError(ValueError):
    """动作不合法或前置条件不满足。"""


# 进程级同意登记：操作员在控制台授权后立即生效，不必等任务重启。
# 同时会把 containment_approved 写进权威 Mission JSON，重启/续跑后仍有效。
_CONSENT: set[str] = set()


def grant_consent(session_id: str) -> None:
    _CONSENT.add(str(session_id))


def revoke_consent(session_id: str) -> None:
    _CONSENT.discard(str(session_id))


def has_consent(session_id: str) -> bool:
    return str(session_id) in _CONSENT


@dataclass
class ContainmentPlan:
    kind: str
    target: str
    command: str
    rollback: str
    reversible: bool
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "target": self.target,
            "command": self.command,
            "rollback": self.rollback,
            "reversible": self.reversible,
            "summary": ACTIONS[self.kind].summary,
            "note": self.note,
        }


def _validated_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        raise ContainmentError(f"不是合法 IP：{value!r}") from None


def _validated_path(value: str, *, allow_quarantine: bool = False) -> str:
    path = str(value or "").strip()
    if not path.startswith("/"):
        raise ContainmentError("文件路径必须是绝对路径")
    if path in {"/", "/etc", "/usr", "/var", "/home", "/root"}:
        raise ContainmentError(f"拒绝对系统目录做隔离：{path}")
    if not allow_quarantine and path.endswith(".quarantine"):
        raise ContainmentError("该路径已是隔离态，请用 restore_file")
    return path


def _validated_pid(value: Any) -> int:
    try:
        pid = int(str(value).strip())
    except (TypeError, ValueError):
        raise ContainmentError(f"不是合法 PID：{value!r}") from None
    if pid <= 1:
        raise ContainmentError("拒绝操作 PID <= 1（init/内核线程）")
    return pid


def build_plan(kind: str, target: Any, *, quarantine_dir: str = "/var/quarantine") -> ContainmentPlan:
    """按动作目录拼装命令与回滚命令。纯函数，不执行任何东西。"""
    normalized_kind = str(kind or "").strip().lower()
    action = ACTIONS.get(normalized_kind)
    if action is None:
        raise ContainmentError(
            f"未知处置动作 {kind!r}；可用：{', '.join(sorted(ACTIONS))}",
        )
    note = ""

    if normalized_kind == "block_ip":
        ip = _validated_ip(target)
        return ContainmentPlan(
            kind=normalized_kind, target=ip,
            command=f"iptables -I INPUT -s {ip} -j DROP",
            rollback=f"iptables -D INPUT -s {ip} -j DROP",
            reversible=True,
        )
    if normalized_kind == "unblock_ip":
        ip = _validated_ip(target)
        return ContainmentPlan(
            kind=normalized_kind, target=ip,
            command=f"iptables -D INPUT -s {ip} -j DROP",
            rollback=f"iptables -I INPUT -s {ip} -j DROP",
            reversible=True,
        )
    if normalized_kind == "quarantine_file":
        path = _validated_path(target)
        dest = f"{quarantine_dir.rstrip('/')}/{path.strip('/').replace('/', '_')}.quarantine"
        return ContainmentPlan(
            kind=normalized_kind, target=path,
            command=f"mkdir -p {shlex.quote(quarantine_dir)} && mv {shlex.quote(path)} {shlex.quote(dest)}",
            rollback=f"mv {shlex.quote(dest)} {shlex.quote(path)}",
            reversible=True,
            note=f"隔离副本保留原相对路径：{dest}",
        )
    if normalized_kind == "restore_file":
        path = _validated_path(target, allow_quarantine=True)
        dest = f"{quarantine_dir.rstrip('/')}/{path.strip('/').replace('/', '_')}.quarantine"
        original = dest[len(quarantine_dir.rstrip('/')) + 1:]
        return ContainmentPlan(
            kind=normalized_kind, target=path,
            command=f"mv {shlex.quote(path)} {shlex.quote(original)}",
            rollback=f"mv {shlex.quote(original)} {shlex.quote(path)}",
            reversible=True,
            note="参数是隔离目录中的路径，恢复目标由文件名反推",
        )
    pid = _validated_pid(target)
    return ContainmentPlan(
        kind=normalized_kind, target=str(pid),
        command=f"kill -TERM {pid}",
        rollback="",
        reversible=False,
        note="进程终止不可逆；确认前请先固化 /proc 与进程树证据",
    )


def preview(kind: str, target: Any, *, quarantine_dir: str = "/var/quarantine") -> dict[str, Any]:
    """只读预览：返回将要执行的命令、回滚命令与可逆性，不做任何变更。"""
    return build_plan(kind, target, quarantine_dir=quarantine_dir).to_dict()


async def execute_plan(
    plan: ContainmentPlan,
    *,
    approved: bool,
    runner: Callable[[str], Any] | None = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """执行处置命令；未获操作员同意一律拒绝。"""
    if not approved:
        raise ContainmentError(
            "处置未获操作员同意。请先让操作员在控制台点击「授权处置」，"
            "或调用 CONFIRM 流程；Agent 无法自行授权。",
        )
    if not plan.reversible and plan.kind == "kill_process":
        raise ContainmentError(
            "kill_process 不提供自动回滚，需操作员在授权处置时单独确认；"
            "当前通道拒绝自动执行。",
        )
    return await run_command(plan.command, runner=runner, timeout=timeout)


async def run_command(
    command: str,
    *,
    runner: Callable[[str], Any] | None = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """执行一条目录内命令；runner 可注入（测试/沙箱）。"""
    if runner is not None:
        result = runner(command)
        if asyncio.iscoroutine(result):
            result = await result
        return {"command": command, "result": result}

    proc = await asyncio.create_subprocess_shell(
        command,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        return {"command": command, "returncode": -1, "stderr": "处置命令超时"}
    return {
        "command": command,
        "returncode": proc.returncode,
        "stdout": stdout.decode("utf-8", errors="replace")[-2000:],
        "stderr": stderr.decode("utf-8", errors="replace")[-2000:],
    }
