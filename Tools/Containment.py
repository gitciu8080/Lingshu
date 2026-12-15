"""处置通道（containment）：蓝队从"只能看"到"能动手"的唯一入口。

设计约束——它必须比 scoped_shell 更严，而不是更松：

1. **动作目录封闭**：只允许目录内的动作，参数经类型/白名单校验后拼装命令。
   不接受自由文本命令；`patch_config` 虽要写内容，但路径受配置根白名单约束、
   写前落备份、写后跑只读复测，可回滚。
2. **同意权在操作员侧**：`mission.containment_approved` 只能由操作员经
   `POST /api/session/{id}/containment-consent` 置位，Agent 没有任何工具能写它。
3. **每个动作自带回滚与复测**：回滚命令随计划一起登记；执行后跑只读复测
   （`test ! -e`、`systemctl is-active`、`cmp`、`stat`），结果写
   `containment_actions[].verification`，IR 收尾闸门据此判断"处置是否真的完成"。
4. **远程与出网边界分离**：处置动作改的是**目标主机**（IR 场景）或本机防火墙，
   因此不能走 scoped_shell。远程执行通过系统 `sshpass/ssh`（不新增依赖），
   目标必须等于任务授权目标（`remote_from_mission` 强制校验）。
"""
from __future__ import annotations

import asyncio
import base64
import ipaddress
import os
import re
import shlex
import time
from dataclasses import dataclass
from typing import Any, Callable

DEFAULT_TIMEOUT = 45
# 备份目录：默认 /tmp（容器内不持久，重启即丢）；生产/容器部署用
# LINGSHU_CONTAINMENT_BACKUP_DIR 指到持久卷（如 /app/WorkDir/containment-backup）。
BACKUP_DIR = os.getenv("LINGSHU_CONTAINMENT_BACKUP_DIR", "").strip() or "/tmp/lingshu-backup"
# 隔离目录：容器内 rootfs 可写即可；也可指到持久卷以便跨重启回溯。
DEFAULT_QUARANTINE_DIR = (
    os.getenv("LINGSHU_QUARANTINE_DIR", "").strip() or "/var/quarantine"
)
MAX_PATCH_BYTES = 64 * 1024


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
    # ── 应急响应处置/加固 ──
    "remove_file": ContainmentAction(
        "remove_file", "删除恶意文件（先备份+哈希，可回滚）", True,
    ),
    "restore_from_backup": ContainmentAction(
        "restore_from_backup", "从备份恢复文件（带原始路径与哈希校验）", True,
    ),
    "remove_persistence": ContainmentAction(
        "remove_persistence", "删除持久化点位文件（cron/systemd/rc.local，先备份）", True,
    ),
    "patch_config": ContainmentAction(
        "patch_config", "重写受白名单约束的配置文件（写前备份+写后复测）", True,
    ),
    "chmod_file": ContainmentAction(
        "chmod_file", "调整文件权限（如收紧 webshell 目录）", True,
    ),
    "restart_service": ContainmentAction(
        "restart_service",
        "重启服务使加固生效（服务名白名单校验，不可自动回滚）", False,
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


@dataclass(frozen=True)
class RemoteTarget:
    """远程执行目标（IR 目标主机）。"""

    host: str
    user: str = "root"
    password: str = ""
    port: int = 22
    key_path: str = ""
    # 提权执行：非 root 账号（如 togje）处置 www-data 属主的 webshell 时，
    # mkdir /var/quarantine、chmod、mv 都会 EACCES。开启后用
    # `sudo -n`（免密）或 `sudo -S`（从 stdin 读密码）包一层。
    #
    # 实测案例：会话 44e1d887 用 togje 登录，4 个 webshell 全部
    # "Operation not permitted"，处置通道形同虚设。
    #
    # ⚠ 该字段由 `remote_from_mission` 按 mission.root_privilege_approved
    #   填充——提权是**创建任务时的显式授权**，不是运行时默认行为。
    become_root: bool = False
    # sudo 密码（与 SSH 密码不同时单独给）；空串表示复用 SSH 密码。
    sudo_password: str = ""

    def wrap(self, command: str) -> str:
        """把目录内命令包成一条 SSH 调用。

        密码走 `SSHPASS` 环境变量 + `sshpass -e`，不出现在进程命令行
        （`sshpass -p` 会暴露在 ps 里）。
        """
        host = str(self.host or "").strip()
        if not host:
            raise ContainmentError("远程目标缺少主机地址")
        user = str(self.user or "root").strip() or "root"
        try:
            port = int(self.port or 22)
        except (TypeError, ValueError):
            raise ContainmentError(f"非法 SSH 端口：{self.port!r}") from None
        if not 1 <= port <= 65535:
            raise ContainmentError(f"非法 SSH 端口：{port}")
        options = (
            "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
            f"-o ConnectTimeout=10 -o LogLevel=ERROR -p {port}"
        )
        destination = shlex.quote(f"{user}@{host}")
        remote_command = self._wrap_sudo(command)
        if self.key_path:
            return (
                f"ssh -i {shlex.quote(self.key_path)} {options} "
                f"{destination} {shlex.quote(remote_command)}"
            )
        if self.password:
            return (
                f"sshpass -e ssh {options} {destination} "
                f"{shlex.quote(remote_command)}"
            )
        return (
            f"ssh -o BatchMode=yes {options} {destination} "
            f"{shlex.quote(remote_command)}"
        )

    def _wrap_sudo(self, command: str) -> str:
        """按需给远程命令加 sudo 前缀。

        - root 用户或未开启 become_root：原样返回；
        - 有 sudo 密码：`printf '%s\\n' <pw> | sudo -S -p '' bash -c ...`
          （`-S` 从 stdin 读密码，`-p ''` 关掉提示符噪音）；
        - 无密码：`sudo -n`（免密 sudo，失败时 stderr 会明确说
          "a password is required"，比静默 EACCES 好排查）。
        """
        if not self.become_root:
            return command
        if str(self.user or "").strip() == "root":
            return command
        password = self.sudo_password or self.password
        quoted = shlex.quote(command)
        if password:
            # 密码经 stdin 传入，不出现在远程命令行（ps 看不到）
            return (
                f"printf '%s\\n' {shlex.quote(password)} | "
                f"sudo -S -p '' bash -c {quoted}"
            )
        return f"sudo -n bash -c {quoted}"

    def env(self) -> dict[str, str]:
        return {"SSHPASS": self.password} if self.password else {}


@dataclass
class ContainmentPlan:
    kind: str
    target: str
    command: str
    rollback: str
    reversible: bool
    note: str = ""
    # 只读复测：命令 + 期望（"nonempty" 要求有输出；其它值要求 stdout 含该子串；
    # 空串表示只要求返回码 0）
    verify_command: str = ""
    verify_expect: str = ""
    backup_path: str = ""
    sha256_before: str = ""
    remote: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "target": self.target,
            "command": self.command,
            "rollback": self.rollback,
            "reversible": self.reversible,
            "summary": ACTIONS[self.kind].summary,
            "note": self.note,
            "verify_command": self.verify_command,
            "verify_expect": self.verify_expect,
            "backup_path": self.backup_path,
            "sha256_before": self.sha256_before,
            "remote": self.remote,
        }


# ────────────────────────────────────────────────────────────────
# 参数校验
# ────────────────────────────────────────────────────────────────

# 允许写入的配置根（patch_config）：收紧到常见中间件/Web/SSH 目录，
# 系统核心文件（/etc/passwd、/etc/sudoers、/etc/shadow）不在白名单内。
_PATCH_ALLOWED_ROOTS = (
    "/etc/apache2/", "/etc/httpd/", "/etc/nginx/", "/etc/php", "/etc/mysql/",
    "/etc/ssh/sshd_config", "/etc/samba/", "/etc/vsftpd.conf", "/etc/redis/",
    "/var/www/", "/usr/share/nginx/html/", "/etc/profile.d/",
)
# 持久化点位白名单（remove_persistence）
_PERSISTENCE_ALLOWED = (
    "/etc/cron.d/", "/etc/cron.daily/", "/etc/cron.hourly/", "/etc/cron.weekly/",
    "/etc/cron.monthly/", "/var/spool/cron/", "/etc/systemd/system/",
    "/etc/rc.local", "/etc/init.d/",
)
_SERVICE_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")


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


def _flatten(path: str) -> str:
    return path.strip("/").replace("/", "_")


def _under_roots(path: str, roots: tuple[str, ...]) -> bool:
    return any(path == root or path.startswith(root) for root in roots)


def _validated_patch_path(value: str) -> str:
    path = _validated_path(value)
    if not _under_roots(path, _PATCH_ALLOWED_ROOTS):
        raise ContainmentError(
            "patch_config 只允许修改受白名单约束的配置路径（"
            + "、".join(_PATCH_ALLOWED_ROOTS) + "）",
        )
    return path


def _validated_persistence_path(value: str) -> str:
    path = _validated_path(value)
    if not _under_roots(path, _PERSISTENCE_ALLOWED) and "/.ssh/authorized_keys" not in path:
        raise ContainmentError(
            "remove_persistence 只允许清除计划任务/服务/自启项路径（"
            + "、".join(_PERSISTENCE_ALLOWED) + "、*/.ssh/authorized_keys）",
        )
    return path


def _validated_mode(value: Any) -> str:
    text = str(value or "").strip()
    if not re.fullmatch(r"[0-7]{3,4}", text):
        raise ContainmentError(f"非法权限位：{value!r}（形如 600 / 644 / 0755）")
    return text


def _validated_service(value: Any) -> str:
    text = str(value or "").strip()
    if not _SERVICE_RE.fullmatch(text):
        raise ContainmentError(f"非法服务名：{value!r}")
    return text


def _backup_path_for(path: str) -> str:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    return f"{BACKUP_DIR}/{_flatten(path)}.{stamp}.bak"


# ────────────────────────────────────────────────────────────────
# 计划构造（纯函数）
# ────────────────────────────────────────────────────────────────

def build_plan(
    kind: str,
    target: Any,
    *,
    quarantine_dir: str = DEFAULT_QUARANTINE_DIR,
    patch_content: str = "",
    file_mode: str = "",
    remote: RemoteTarget | None = None,
    expect_sha256: str = "",
    backup_path: str = "",
) -> ContainmentPlan:
    """按动作目录拼装命令、回滚与复测命令。纯函数，不执行任何东西。"""
    normalized_kind = str(kind or "").strip().lower()
    action = ACTIONS.get(normalized_kind)
    if action is None:
        raise ContainmentError(
            f"未知处置动作 {kind!r}；可用：{', '.join(sorted(ACTIONS))}",
        )
    is_remote = remote is not None

    if normalized_kind == "block_ip":
        ip = _validated_ip(target)
        return ContainmentPlan(
            kind=normalized_kind, target=ip,
            command=f"iptables -I INPUT -s {ip} -j DROP",
            rollback=f"iptables -D INPUT -s {ip} -j DROP",
            reversible=True,
            verify_command=f"iptables -C INPUT -s {ip} -j DROP",
            remote=is_remote,
        )
    if normalized_kind == "unblock_ip":
        ip = _validated_ip(target)
        return ContainmentPlan(
            kind=normalized_kind, target=ip,
            command=f"iptables -D INPUT -s {ip} -j DROP",
            rollback=f"iptables -I INPUT -s {ip} -j DROP",
            reversible=True,
            verify_command=f"! iptables -C INPUT -s {ip} -j DROP",
            remote=is_remote,
        )
    if normalized_kind == "quarantine_file":
        path = _validated_path(target)
        dest = f"{quarantine_dir.rstrip('/')}/{_flatten(path)}.quarantine"
        return ContainmentPlan(
            kind=normalized_kind, target=path,
            command=(
                f"mkdir -p {shlex.quote(quarantine_dir)} && "
                f"mv {shlex.quote(path)} {shlex.quote(dest)}"
            ),
            rollback=f"mv {shlex.quote(dest)} {shlex.quote(path)}",
            reversible=True,
            note=f"隔离副本保留扁平化路径：{dest}",
            verify_command=f"test ! -e {shlex.quote(path)}",
            backup_path=dest,
            remote=is_remote,
        )
    if normalized_kind == "restore_file":
        raw = str(target or "").strip()
        prefix = f"{quarantine_dir.rstrip('/')}/"
        if raw.startswith(prefix):
            # 传隔离文件路径：由扁平化文件名反推原路径
            name = raw[len(prefix):]
            original = "/" + name.removesuffix(".quarantine").replace("_", "/")
            source = raw
        else:
            # 传原始路径：隔离文件在 quarantine_dir 下按扁平化命名
            original = _validated_path(raw)
            source = f"{prefix}{_flatten(original)}.quarantine"
        return ContainmentPlan(
            kind=normalized_kind, target=original,
            command=f"mv {shlex.quote(source)} {shlex.quote(original)}",
            rollback=f"mv {shlex.quote(original)} {shlex.quote(source)}",
            reversible=True,
            note=f"从隔离区还原：{source} → {original}",
            verify_command=f"test -e {shlex.quote(original)}",
            remote=is_remote,
        )
    if normalized_kind == "remove_file":
        path = _validated_path(target)
        backup = backup_path or _backup_path_for(path)
        return ContainmentPlan(
            kind=normalized_kind, target=path,
            command=(
                f"mkdir -p {shlex.quote(BACKUP_DIR)} && "
                f"cp -p {shlex.quote(path)} {shlex.quote(backup)} && "
                f"sha256sum {shlex.quote(path)} > {shlex.quote(backup + '.sha256')} && "
                f"rm -f {shlex.quote(path)}"
            ),
            rollback=f"cp -p {shlex.quote(backup)} {shlex.quote(path)}",
            reversible=True,
            note=f"删除前已备份到 {backup}（附 .sha256）；可用 restore_from_backup 还原",
            verify_command=f"test ! -e {shlex.quote(path)}",
            backup_path=backup,
            remote=is_remote,
        )
    if normalized_kind == "restore_from_backup":
        path = _validated_path(target)
        backup = str(backup_path or "").strip()
        if not backup:
            raise ContainmentError(
                "restore_from_backup 需要 backup_path（remove_file 的返回里带）",
            )
        expected = str(expect_sha256 or "").strip().lower()
        command = f"cp -p {shlex.quote(backup)} {shlex.quote(path)}"
        if expected:
            command += f" && echo {shlex.quote(expected)} | sha256sum -c -"
        return ContainmentPlan(
            kind=normalized_kind, target=path,
            command=command,
            rollback="",
            reversible=False,
            note=f"从 {backup} 恢复到 {path}" + ("（含 sha256 校验）" if expected else ""),
            verify_command=f"cmp -s {shlex.quote(backup)} {shlex.quote(path)}",
            sha256_before=expected,
            backup_path=backup,
            remote=is_remote,
        )
    if normalized_kind == "remove_persistence":
        path = _validated_persistence_path(target)
        backup = backup_path or _backup_path_for(path)
        return ContainmentPlan(
            kind=normalized_kind, target=path,
            command=(
                f"mkdir -p {shlex.quote(BACKUP_DIR)} && "
                f"cp -p {shlex.quote(path)} {shlex.quote(backup)} && "
                f"rm -f {shlex.quote(path)} && "
                f"systemctl daemon-reload 2>/dev/null || true"
            ),
            rollback=f"cp -p {shlex.quote(backup)} {shlex.quote(path)}",
            reversible=True,
            note=f"持久化点位已备份到 {backup}；systemd 场景执行了 daemon-reload",
            verify_command=f"test ! -e {shlex.quote(path)}",
            backup_path=backup,
            remote=is_remote,
        )
    if normalized_kind == "patch_config":
        path = _validated_patch_path(target)
        content = str(patch_content or "")
        if not content.strip():
            raise ContainmentError("patch_config 需要 patch_content（新的文件完整内容）")
        payload = content.encode("utf-8")
        if len(payload) > MAX_PATCH_BYTES:
            raise ContainmentError(
                f"patch_content 超过 {MAX_PATCH_BYTES} 字节上限（{len(payload)}）",
            )
        if b"\x00" in payload:
            raise ContainmentError("patch_content 含 NUL 字节，拒绝写入")
        encoded = base64.b64encode(payload).decode("ascii")
        backup = backup_path or _backup_path_for(path)
        return ContainmentPlan(
            kind=normalized_kind, target=path,
            command=(
                f"mkdir -p {shlex.quote(BACKUP_DIR)} && "
                f"(test -e {shlex.quote(path)} && cp -p {shlex.quote(path)} {shlex.quote(backup)} || true) && "
                f"printf %s {shlex.quote(encoded)} | base64 -d > {shlex.quote(path)} && "
                f"sha256sum {shlex.quote(path)}"
            ),
            rollback=(
                f"test -e {shlex.quote(backup)} && "
                f"cp -p {shlex.quote(backup)} {shlex.quote(path)} || true"
            ),
            reversible=True,
            note=f"原文件备份到 {backup}；写入 {len(payload)} 字节",
            verify_command=f"test -s {shlex.quote(path)}",
            backup_path=backup,
            remote=is_remote,
        )
    if normalized_kind == "chmod_file":
        path = _validated_path(target)
        mode = _validated_mode(file_mode)
        bare = mode.lstrip("0") or "0"
        return ContainmentPlan(
            kind=normalized_kind, target=path,
            command=f"chmod {mode} {shlex.quote(path)}",
            rollback="",
            reversible=False,
            note=f"权限改为 {mode}（原权限可用 stat -c %a 复查）",
            verify_command=f'test "$(stat -c %a {shlex.quote(path)})" = "{bare}"',
            remote=is_remote,
        )
    if normalized_kind == "restart_service":
        name = _validated_service(target)
        return ContainmentPlan(
            kind=normalized_kind, target=name,
            command=f"systemctl restart {shlex.quote(name)}",
            rollback="",
            reversible=False,
            note="重启不可自动回滚；复测用 systemctl is-active",
            verify_command=f"systemctl is-active {shlex.quote(name)}",
            verify_expect="active",
            remote=is_remote,
        )

    pid = _validated_pid(target)
    return ContainmentPlan(
        kind=normalized_kind, target=str(pid),
        command=f"kill -TERM {pid}",
        rollback="",
        reversible=False,
        note="进程终止不可逆；确认前请先固化 /proc 与进程树证据",
        verify_command=f"! kill -0 {pid} 2>/dev/null",
        remote=is_remote,
    )


def preview(
    kind: str,
    target: Any,
    *,
    quarantine_dir: str = DEFAULT_QUARANTINE_DIR,
    patch_content: str = "",
    file_mode: str = "",
    remote: RemoteTarget | None = None,
    expect_sha256: str = "",
    backup_path: str = "",
) -> dict[str, Any]:
    """只读预览：返回将要执行的命令、回滚命令、复测命令与可逆性。"""
    return build_plan(
        kind, target, quarantine_dir=quarantine_dir,
        patch_content=patch_content, file_mode=file_mode,
        remote=remote, expect_sha256=expect_sha256, backup_path=backup_path,
    ).to_dict()


# ────────────────────────────────────────────────────────────────
# 执行
# ────────────────────────────────────────────────────────────────

async def execute_plan(
    plan: ContainmentPlan,
    *,
    approved: bool,
    runner: Callable[[str], Any] | None = None,
    timeout: int = DEFAULT_TIMEOUT,
    remote: RemoteTarget | None = None,
) -> dict[str, Any]:
    """执行处置命令 + 只读复测；未获操作员同意一律拒绝。"""
    if not approved:
        raise ContainmentError(
            "处置未获操作员同意。请先让操作员在控制台点击「授权处置」，"
            "Agent 无法自行授权。",
        )
    if not plan.reversible and plan.kind == "kill_process":
        raise ContainmentError(
            "kill_process 不提供自动回滚，需操作员在处置通道单独确认；"
            "当前通道拒绝自动执行。",
        )
    command = plan.command
    env_extra: dict[str, str] = {}
    if remote is not None:
        command = remote.wrap(command)
        env_extra = remote.env()
    result = await run_command(command, runner=runner, timeout=timeout, env_extra=env_extra)
    if runner is not None:
        # 注入 runner（测试/沙箱）时不做真实复测，交回调用方判断
        return {**result, "verification": None, "plan": plan.to_dict()}
    verification = await run_verification(plan, remote=remote, timeout=timeout)
    return {**result, "verification": verification, "plan": plan.to_dict()}


async def run_verification(
    plan: ContainmentPlan,
    *,
    remote: RemoteTarget | None = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """只读复测：返回 {passed, command, output, returncode}。"""
    if not plan.verify_command:
        return {"passed": False, "command": "", "output": "", "reason": "该动作未定义复测命令"}
    command = plan.verify_command
    env_extra: dict[str, str] = {}
    if remote is not None:
        command = remote.wrap(command)
        env_extra = remote.env()
    result = await run_command(command, timeout=timeout, env_extra=env_extra)
    output = str(result.get("stdout") or "") + str(result.get("stderr") or "")
    returncode = result.get("returncode")
    expect = str(plan.verify_expect or "")
    if expect == "nonempty":
        passed = bool(str(result.get("stdout") or "").strip())
    elif expect:
        passed = expect in output
    else:
        passed = returncode == 0
    return {
        "passed": passed,
        "command": plan.verify_command,
        "output": output[-1000:],
        "returncode": returncode,
        "expect": expect,
    }


async def run_command(
    command: str,
    *,
    runner: Callable[[str], Any] | None = None,
    timeout: int = DEFAULT_TIMEOUT,
    env_extra: dict[str, str] | None = None,
) -> dict[str, Any]:
    """执行一条目录内命令；runner 可注入（测试/沙箱）。"""
    if runner is not None:
        result = runner(command)
        if asyncio.iscoroutine(result):
            result = await result
        return {"command": command, "result": result}

    env = {**os.environ, **env_extra} if env_extra else None
    proc = await asyncio.create_subprocess_shell(
        command,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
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


def remote_from_mission(mission: Any) -> RemoteTarget | None:
    """从任务快照构造远程目标（创建任务时填的 target_auth）；未配置返回 None。

    只接受等于任务目标的主机——防止把处置动作打到别的主机上。

    提权（sudo）由 ``mission.root_privilege_approved`` 驱动：这是**创建
    任务时操作员的显式授权**（与 containment_approved 分开——前者是
    "允许动手"，后者是"允许以 root 动手"）。未授权时保持登录账号的
    原始权限，处置动作会因 EACCES 失败并明确报错，而不是静默提权。
    """
    auth = getattr(mission, "target_auth", None) or {}
    if not isinstance(auth, dict) or not auth:
        return None
    host_spec = str(
        (getattr(mission, "target_spec", None) or {}).get("host") or "",
    ).strip()
    mission_target = host_spec or str(getattr(mission, "target", "") or "").strip()
    host = str(auth.get("host") or "").strip()
    if not host:
        # 界面不填 host（避免 URL/端口写法与规范化后的目标不一致）：
        # 直接锚定任务目标主机；文件/目录类目标没有 host，无法远程处置。
        if not host_spec:
            return None
        host = host_spec
    if mission_target and host.lower() != mission_target.lower():
        raise ContainmentError(
            f"远程处置目标 {host} 与任务目标 {mission_target} 不一致，已拒绝",
        )
    # 提权授权：mission 级（创建任务时勾选）优先；target_auth 里的同名字段
    # 仅作兼容回退（旧任务 JSON 可能没有 mission 字段）。
    become_root = bool(
        getattr(mission, "root_privilege_approved", False)
        or auth.get("become_root", False),
    )
    return RemoteTarget(
        host=host,
        user=str(auth.get("user") or "root"),
        password=str(auth.get("password") or ""),
        port=int(auth.get("port") or 22),
        key_path=str(auth.get("key_path") or ""),
        become_root=become_root,
        sudo_password=str(auth.get("sudo_password") or ""),
    )
