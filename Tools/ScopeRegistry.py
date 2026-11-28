"""动态授权范围注册表。

任务启动时从 TargetSpec 初始化（含 DNS 解析结果），
之后仅允许经 ScopeAuditor 审核通过的内网 IP / 网段扩容。
每次变更自动持久化到 MissionState.authorized_scope 并推送 SSE 事件。
"""
from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable
from datetime import datetime
from typing import Any

# 始终放行的本机地址
_ALWAYS_ALLOWED = frozenset({"127.0.0.1", "::1", "0.0.0.0"})

# 工具参数扫描：这些键名声明了"目标"，值直接纳入范围判定。
_HOST_ARG_KEYS = frozenset({
    "host", "hostname", "url", "uri", "target", "address", "lhost", "rhost", "ip",
})
_URL_RE = re.compile(r"https?://([^/\s:]+)", re.IGNORECASE)
_IP_PORT_RE = re.compile(r"((?:\d{1,3}\.){3}\d{1,3})(?::\d{1,5})?")


def _iter_strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _iter_strings(item)
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            yield from _iter_strings(item)


def _normalize_host_value(value: str) -> str:
    """把 URL / 主机:端口 / 裸主机统一成主机部分（用于拒绝信息展示）。"""
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0].rsplit("@", 1)[-1]
    if text.startswith("["):
        end = text.find("]")
        return text[1:end] if end > 0 else ""
    if text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text.strip()


class ScopeRegistry:
    """授权范围注册表 — scoped_shell 的语义级 IP 判定后端。"""

    def __init__(self) -> None:
        self._ips: set[str] = set(_ALWAYS_ALLOWED)
        self._networks: set[ipaddress.IPv4Network] = set()
        self._hostnames: set[str] = set()
        # 观测对象（攻击者基础设施）：登记供处置/被动分析，永不并入 _ips
        self._observers: dict[str, dict[str, str]] = {}
        # 扩容记录: [{ip, evidence, approved_by, timestamp}]
        self.expansions: list[dict[str, str]] = []

    # ── 初始化 ──────────────────────────────────────────

    def add_base_target(self, host: str) -> None:
        """注册初始授权目标（IP 或主机名）。"""
        try:
            ip = str(ipaddress.ip_address(host))
            self._ips.add(ip)
            return
        except ValueError:
            pass
        # 主机名：注册 hostname，并尝试 DNS 解析把结果 IP 也纳入
        self._hostnames.add(host)
        try:
            for family, _, _, _, sockaddr in socket.getaddrinfo(host, None):
                if family == socket.AF_INET:
                    self._ips.add(sockaddr[0])
        except socket.gaierror:
            pass  # 解析失败仅保留 hostname 匹配

    def restore(self, persisted: dict[str, Any]) -> None:
        """从持久化的 authorized_scope 恢复（崩溃恢复用）。"""
        for ip in persisted.get("ips", []):
            self._ips.add(ip)
        for cidr in persisted.get("networks", []):
            try:
                self._networks.add(ipaddress.ip_network(cidr, strict=False))
            except ValueError:
                continue
        for hn in persisted.get("hostnames", []):
            self._hostnames.add(hn)
        self.expansions = list(persisted.get("expansions", []))

    # ── 查询 ──────────────────────────────────────────

    def is_ip_allowed(self, ip_str: str) -> bool:
        """语义级判定：IP 在白名单或任一授权网段内即放行。"""
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        normalized = str(addr)
        if normalized in self._ips:
            return True
        if isinstance(addr, ipaddress.IPv4Address):
            return any(addr in net for net in self._networks)
        return False

    def is_hostname_allowed(self, hostname: str) -> bool:
        return hostname in self._hostnames

    def is_target_allowed(self, target: str) -> bool:
        """判定目标字符串（IP/域名，可带端口/协议前缀）是否已进入授权范围。

        统一入口：自动剥离 ``scheme://``、路径与端口后取主机部分，
        依次做 IP 白名单与主机名匹配。供惰性范围审批与 dispatch_attack
        的 scope 检查共用，避免各调用点重复实现剥离逻辑。
        """
        host = str(target or "").strip()
        if not host:
            return False
        if "://" in host:
            host = host.split("://", 1)[1]
        host = host.split("/", 1)[0].rsplit("@", 1)[-1].split(":", 1)[0].strip()
        if not host:
            return False
        return self.is_ip_allowed(host) or self.is_hostname_allowed(host)

    def is_any_target_in_command(self, command: str) -> bool:
        """检查命令中是否包含了任一已授权的 IP、网段内 IP 或主机名。"""
        import re
        _IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
        for hn in self._hostnames:
            if hn in command:
                return True
        for ip in self._ips:
            if ip in command:
                return True
        for candidate in _IP_RE.findall(command):
            if self.is_ip_allowed(candidate):
                return True
        return False

    def arguments_out_of_scope(self, arguments: dict[str, Any]) -> list[str]:
        """工具参数里不在授权范围内的主机（供权限钩子 fail-closed）。

        用于外部工具（AntSword MCP 等）的 check_permissions：这类工具此前只
        校验 ``exploitation_approved``，URL 目标从不经过范围注册表——已批准
        的任务可以把 shell 指向任意主机。这里扫 URL、``ip:port`` 与显式目标
        字段；没有目标参数的工具（如 shell_list）返回空列表，不误伤。
        """
        candidates: list[str] = []
        for key, value in (arguments or {}).items():
            if (
                str(key).lower() in _HOST_ARG_KEYS
                and isinstance(value, str)
                and value.strip()
            ):
                candidates.append(value.strip())
        for value in (arguments or {}).values():
            for text in _iter_strings(value):
                for match in _URL_RE.finditer(text):
                    candidates.append(match.group(1))
                ip_port = _IP_PORT_RE.fullmatch(text.strip())
                if ip_port:
                    candidates.append(ip_port.group(1))
        hosts = {
            normalized for normalized in (
                _normalize_host_value(item) for item in candidates
            )
            if normalized
        }
        return sorted(
            host for host in hosts if not self.is_target_allowed(host)
        )

    def snapshot(self) -> dict[str, Any]:
        """当前授权范围快照（用于持久化 / SSE 推送）。"""
        return {
            "ips": sorted(self._ips - set(_ALWAYS_ALLOWED)),
            "networks": sorted(str(n) for n in self._networks),
            "hostnames": sorted(self._hostnames),
            "observers": sorted(self._observers),
            "expansions": self.expansions,
        }

    # ── 观测对象（攻击者基础设施）：登记但**不授予出网** ──────
    # IR 双轨范围的第一轨：受害主机/授权目标可读可采（走上面的 _ips），
    # 攻击者基础设施只登记，供被动分析与封禁处置引用；不并入 _ips，
    # 所以主动扫描攻击者基础设施仍然会被出网校验拦住。

    def register_observer(
        self,
        ip_str: str,
        *,
        role: str = "attacker-infra",
        evidence: str = "",
        source: str = "",
    ) -> str:
        """登记一个观测对象（攻击者 IP），登记本身不授予任何出网权限。"""
        addr = ipaddress.ip_address(ip_str)
        normalized = str(addr)
        if normalized in _ALWAYS_ALLOWED:
            return f"[跳过] {normalized} 为本机地址"
        if normalized in self._observers:
            self._observers[normalized]["last_seen"] = datetime.now().isoformat()
            return f"[已存在] {normalized} 已是观测对象"
        now = datetime.now().isoformat()
        self._observers[normalized] = {
            "role": str(role or "attacker-infra")[:40],
            "evidence": str(evidence or "")[:300],
            "source": str(source or "")[:80],
            "first_seen": now,
            "last_seen": now,
        }
        return f"[登记] {normalized} 已登记为观测对象（{role}，不授予出网）"

    def restore_observer(
        self,
        ip_str: str,
        record: dict[str, Any] | None = None,
    ) -> None:
        """从持久化的 observers 记录恢复观测对象（保留首末次时间）。

        与 ``register_observer`` 的区别：恢复不是新观测，不能把 first_seen
        重置成现在——处置报告按首次发现时间排序。IP 非法时静默跳过，旧任务
        的脏数据不应阻断恢复。
        """
        try:
            normalized = str(ipaddress.ip_address(ip_str))
        except ValueError:
            return
        if normalized in _ALWAYS_ALLOWED:
            return
        data = dict(record or {})
        now = datetime.now().isoformat()
        self._observers[normalized] = {
            "role": str(data.get("role") or "attacker-infra")[:40],
            "evidence": str(data.get("evidence") or "")[:300],
            "source": str(data.get("source") or "")[:80],
            "first_seen": str(data.get("first_seen") or now),
            "last_seen": str(data.get("last_seen") or now),
        }

    def is_observer(self, ip_str: str) -> bool:
        """该地址是否已登记为观测对象（仅供处置与被动分析使用）。"""
        try:
            return str(ipaddress.ip_address(ip_str)) in self._observers
        except ValueError:
            return False

    def observers(self) -> dict[str, dict[str, str]]:
        return dict(self._observers)

    # ── 扩容（仅由 Orchestrator 经审核后调用）──────────────

    def add_ip(self, ip_str: str, evidence: str, approved_by: str = "ScopeAuditor") -> str:
        """将单个 IP 加入授权范围。"""
        addr = ipaddress.ip_address(ip_str)  # 格式校验
        normalized = str(addr)
        if normalized in _ALWAYS_ALLOWED:
            return f"[已存在] {normalized} 为本机地址，无需授权"
        if self.is_ip_allowed(normalized):
            return f"[已存在] {normalized} 已在授权范围内"
        self._ips.add(normalized)
        self.expansions.append({
            "ip": normalized,
            "evidence": evidence[:500],
            "approved_by": approved_by,
        })
        return f"[批准] {normalized} 已加入授权范围"

    def add_network(self, cidr: str, evidence: str, approved_by: str = "ScopeAuditor") -> str:
        """将网段加入授权范围（如 10.42.0.0/16）。"""
        net = ipaddress.ip_network(cidr, strict=False)
        if net in self._networks:
            return f"[已存在] {net} 已在授权范围内"
        self._networks.add(net)
        self.expansions.append({
            "network": str(net),
            "evidence": evidence[:500],
            "approved_by": approved_by,
        })
        return f"[批准] {net} 已加入授权范围"
