"""蓝队边界的双面性：既不能卡住合法取证，也不能放过真正的破坏。

2026-11-28 复盘发现挡反了：
- `grep 45.33.32.156 /var/log/auth.log`、`tcpdump -r case.pcap host <C2 IP>`
  被"命令包含范围外 IP"直接拒绝——IR 最核心的分析动作做不了；
- 而 `iptables -F`、`systemctl stop`、`kill -9`、`pkill` 这些真能搞坏主机
  的动作不在拦截清单里；
- `reboot` 按词边界匹配，连 `grep reboot /var/log/syslog` 都拦。
"""
from __future__ import annotations

import unittest

from Tools.ScopeRegistry import ScopeRegistry
from Tools.tooling import _validate_scoped_command


def _registry(*targets: str) -> ScopeRegistry:
    registry = ScopeRegistry()
    for target in targets:
        registry.add_base_target(target)
    return registry


class LocalAnalysisAllowedTest(unittest.TestCase):
    """本地命令里的 IP 是数据，不是出网目标。"""

    def setUp(self) -> None:
        self.registry = _registry("10.0.0.5")

    def _allows(self, command: str) -> None:
        try:
            _validate_scoped_command(command, "10.0.0.5", self.registry)
        except Exception as exc:  # noqa: BLE001
            self.fail(f"应放行但被拒: {command} -> {exc}")

    def test_log_grep_with_foreign_ip(self) -> None:
        self._allows("grep 45.33.32.156 /var/log/auth.log")
        self._allows("grep -c 'Failed password' /var/log/auth.log")

    def test_pcap_analysis_with_foreign_ip(self) -> None:
        self._allows("tcpdump -r case.pcap host 45.33.32.156")
        self._allows('tshark -r a.pcap -Y "ip.addr==45.33.32.156"')

    def test_strings_and_hash_on_samples(self) -> None:
        self._allows("strings -n 8 sample.bin | grep 8.8.8.8")
        self._allows("md5sum sample.bin")

    def test_grep_reboot_is_log_search_not_reboot(self) -> None:
        self._allows("grep reboot /var/log/syslog")

    def test_yara_scan_of_samples(self) -> None:
        self._allows("yara -r rules.yar /evidence/")


class EgressStillGuardedTest(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = _registry("10.0.0.5")

    def _blocks(self, command: str) -> None:
        with self.assertRaises(Exception, msg=f"应拒绝但放行: {command}"):
            _validate_scoped_command(command, "10.0.0.5", self.registry)

    def test_network_tool_to_unauthorized_host(self) -> None:
        self._blocks("curl http://1.2.3.4/admin")
        self._blocks("nmap -sV 1.2.3.4")

    def test_network_tool_without_authorized_target(self) -> None:
        self._blocks("curl -s http://example.org/")

    def test_network_tool_to_authorized_host_is_allowed(self) -> None:
        _validate_scoped_command("nmap -sV 10.0.0.5", "10.0.0.5", self.registry)


class DestructiveActionTest(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = _registry("10.0.0.5")

    def _blocks(self, command: str) -> None:
        with self.assertRaises(PermissionError, msg=f"应拒绝但放行: {command}"):
            _validate_scoped_command(command, "10.0.0.5", self.registry)

    def test_host_power_actions_blocked_at_command_position(self) -> None:
        self._blocks("reboot")
        self._blocks("cat x; reboot")
        self._blocks("sudo shutdown -h now")
        self._blocks("systemctl reboot")

    def test_containment_like_actions_go_through_dedicated_channel(self) -> None:
        self._blocks("iptables -F")
        self._blocks("systemctl stop nginx")
        self._blocks("kill -9 1234")
        self._blocks("pkill -f suspicious")
        self._blocks("shred -u /var/log/auth.log")

    def test_root_wipe_still_blocked(self) -> None:
        self._blocks("rm -rf /")
        self._blocks("mkfs.ext4 /dev/sdb1")
        self._blocks("dd if=/dev/zero of=/dev/sda")


if __name__ == "__main__":
    unittest.main()
