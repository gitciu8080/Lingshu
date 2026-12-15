"""会话 44e1d887 复盘：IR 纯蓝队路线的 IOC 抽取与处置提权。

## 为什么失败（2026-12-14 实测）

会话 44e1d887 是 WordPress 失陷处置（incident_response），57 次
scoped_shell + 4 次 contain_apply，取证完整（4 枚 webshell 全部实测
可用），最终 phase=failed。三个结构性缺陷：

1. **IOC 事实为 0**：`extract_iocs` 只写在 `Orchestrator.dispatch_attack`
   里，而纯蓝队 IR 路线（Recon → Hunt/Detect 取证 → 处置）**从不经过
   dispatch_attack**。`ir_completion_gate` 的「≥1 条 IOC 事实」判据
   永远无法满足。
2. **Recon 题型信号污染 facts**：`extract_recon_signals` 在 IR 模式下
   也跑，往 facts 里塞 "Recon 工具输出确认文件类型信号：DEX"（category=
   reverse）。IR 没有"题型"概念，这些是纯噪音。
3. **处置通道无提权**：`RemoteTarget` 只用 SSH 账号直接执行，
   `togie` 非 root 时 `mkdir /var/quarantine`、`chmod`、`mv` 全部
   EACCES（日志：`chmod: Operation not permitted`），4 枚 webshell
   一个都没清掉。

本文件锁定这三处修复。
"""
from __future__ import annotations

import unittest

from core.TaskState import MissionState, MissionStore, Phase
from Tools.Containment import RemoteTarget, remote_from_mission


def _ir_mission(*, target_auth: dict | None = None) -> MissionState:
    mission = MissionState(
        target="10.8.128.122",
        goal="找出入侵者上传的 webshell，找到入侵者IP，并清除webshell，对服务器进行加固操作。",
        authorized=True,
        mission_mode="incident_response",
        target_spec={"kind": "network", "host": "10.8.128.122"},
    )
    mission.containment_approved = True
    if target_auth is not None:
        mission.target_auth = target_auth
    mission.transition(Phase.IR_IDENTIFICATION, "进入IR")
    return mission


class IRReconSignalSuppressionTest(unittest.TestCase):
    """IR 模式不产生题型信号 facts（只产生 IOC）。"""

    def test_ir_mode_skips_recon_signal_facts(self) -> None:
        """IR 任务登记侦察报告时不写 category=reverse 的题型 facts。"""
        from agent.evidence import register_expert_report

        mission = _ir_mission()
        store = MissionStore()
        report = (
            "## 侦察结果\n\n"
            "文件类型：DEX\n"
            "发现可疑外联 45.33.32.156:4444\n"
        )
        register_expert_report(
            mission, store,
            source="Ethan - 网络侦察专家",
            kind="recon_report",
            report=report,
            extract_signal_facts=True,   # 调用方即使传 True，IR 也应跳过
            save=False,
        )
        categories = [str(f.category or "") for f in mission.facts]
        self.assertNotIn(
            "reverse", categories,
            f"IR 任务不应产生题型 facts，实际：{categories}",
        )

    def test_non_ir_mode_still_extracts_signal_facts(self) -> None:
        """回归：CTF/渗透模式仍要抽题型信号（不能一刀切关掉）。"""
        from agent.evidence import register_expert_report

        mission = MissionState(
            target="10.8.128.122", goal="pwn 题目", authorized=True,
            mission_mode="ctf",
            target_spec={"kind": "network", "host": "10.8.128.122"},
        )
        store = MissionStore()
        register_expert_report(
            mission, store,
            source="Ethan - 网络侦察专家",
            kind="recon_report",
            report="文件类型：DEX\n",
            extract_signal_facts=True,
            save=False,
        )
        categories = [str(f.category or "") for f in mission.facts]
        self.assertIn("reverse", categories)


class IRIocExtractionTest(unittest.TestCase):
    """IR 报告统一抽取 IOC 事实（不依赖 dispatch_attack）。"""

    def test_expert_report_registers_ioc_facts(self) -> None:
        """hunt/detect 报告里的攻击者 IP 应变成 IOC 事实。"""
        from agent.evidence import register_expert_report

        mission = _ir_mission()
        store = MissionStore()
        report = (
            "## 日志时间线\n\n"
            "15:32:11 45.33.32.156 POST /uploads/shell.php 200\n"
            "15:33:02 45.33.32.156 GET /uploads/shell.php?cmd=id 200\n"
            "样本 SHA256: 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f\n"
        )
        register_expert_report(
            mission, store,
            source="hunt",
            kind="hunt_report",
            report=report,
            save=False,
        )
        iocs = [f for f in mission.facts if str(f.category or "") == "ioc"]
        self.assertGreaterEqual(
            len(iocs), 2,
            f"应至少抽出 IP 与 SHA256 两条 IOC，实际：{[f.content for f in mission.facts]}",
        )
        contents = " ".join(str(f.content) for f in iocs)
        self.assertIn("45.33.32.156", contents)
        self.assertIn("275a021b", contents)

    def test_private_ip_allowed_for_ir(self) -> None:
        """IR 攻击者常来自内网，私网 IP 必须能抽出来。"""
        from agent.evidence import register_expert_report

        mission = _ir_mission()
        store = MissionStore()
        register_expert_report(
            mission, store,
            source="detect",
            kind="detect_report",
            report="横向移动来源 192.168.1.77 尝试登录 22 次\n",
            save=False,
        )
        contents = " ".join(
            str(f.content) for f in mission.facts
            if str(f.category or "") == "ioc"
        )
        self.assertIn("192.168.1.77", contents)

    def test_non_ir_mode_does_not_register_iocs(self) -> None:
        """回归：CTF 模式不走 IR 的 IOC 抽取（避免污染 facts）。"""
        from agent.evidence import register_expert_report

        mission = MissionState(
            target="10.8.128.122", goal="pwn", authorized=True,
            mission_mode="ctf",
            target_spec={"kind": "network", "host": "10.8.128.122"},
        )
        store = MissionStore()
        register_expert_report(
            mission, store,
            source="recon",
            kind="recon_report",
            report="45.33.32.156 开放 80/tcp\n",
            save=False,
        )
        iocs = [f for f in mission.facts if str(f.category or "") == "ioc"]
        self.assertEqual(iocs, [], "CTF 模式不应产生 IOC 事实")

    def test_observer_registered_for_attacker_ip(self) -> None:
        """攻击者 IP 应登记为观测对象（供处置引用，不授予出网）。"""
        from agent.evidence import register_expert_report
        from Tools.ScopeRegistry import ScopeRegistry

        mission = _ir_mission()
        store = MissionStore()
        registry = ScopeRegistry()
        register_expert_report(
            mission, store,
            source="hunt",
            kind="hunt_report",
            report="攻击源 45.33.32.156 发起 200 次请求\n",
            scope_registry=registry,
            save=False,
        )
        observers = [str(getattr(o, "ip", "") or "") for o in (mission.observers or [])]
        self.assertTrue(
            any("45.33.32.156" in v for v in observers),
            f"应登记观测对象，实际：{mission.observers}",
        )


class ContainmentPrivilegeEscalationTest(unittest.TestCase):
    """处置通道 sudo 提权（非 root 账号处置 www-data 属主文件）。"""

    def test_root_user_not_wrapped(self) -> None:
        """root 账号不需要 sudo 包装。"""
        target = RemoteTarget(host="10.8.128.122", user="root", password="x")
        wrapped = target.wrap("rm -f /tmp/x")
        self.assertNotIn("sudo", wrapped)

    def test_non_root_wrapped_with_sudo_when_enabled(self) -> None:
        """非 root + become_root=True → 命令被 sudo 包装。"""
        target = RemoteTarget(
            host="10.8.128.122", user="togie", password="12345",
            become_root=True,
        )
        wrapped = target.wrap("chmod 755 /var/www/html/uploads")
        self.assertIn("sudo", wrapped)
        self.assertIn("chmod 755", wrapped)

    def test_non_root_not_wrapped_when_disabled(self) -> None:
        """become_root=False 时保持原行为（客户显式关闭）。"""
        target = RemoteTarget(
            host="10.8.128.122", user="togie", password="12345",
            become_root=False,
        )
        wrapped = target.wrap("chmod 755 /var/www/html/uploads")
        self.assertNotIn("sudo", wrapped)

    def test_sudo_password_not_in_remote_command_line(self) -> None:
        """sudo 密码必须经 stdin 传入，不能出现在远程命令行（ps 可见）。"""
        target = RemoteTarget(
            host="10.8.128.122", user="togie", password="ssh-pw",
            become_root=True, sudo_password="sudo-secret-pw",
        )
        wrapped = target.wrap("rm -f /tmp/x")
        # 密码出现在 printf 的 stdin 参数里是必要的；关键是它不在
        # `sudo -S` 之后作为参数（那样 ps 能看到）
        self.assertIn("sudo -S", wrapped)
        self.assertIn("printf", wrapped)
        self.assertNotIn("sudo -S -p '' sudo-secret-pw", wrapped)

    def test_sudo_password_falls_back_to_ssh_password(self) -> None:
        """未单独给 sudo 密码时复用 SSH 密码（常见单账号场景）。"""
        target = RemoteTarget(
            host="10.8.128.122", user="togie", password="same-pw",
            become_root=True,
        )
        wrapped = target.wrap("whoami")
        self.assertIn("same-pw", wrapped)

    def test_no_password_uses_noninteractive_sudo(self) -> None:
        """无密码时用 sudo -n（免密 sudo），失败信息比静默 EACCES 清晰。"""
        target = RemoteTarget(
            host="10.8.128.122", user="togie", password="",
            become_root=True,
        )
        wrapped = target.wrap("whoami")
        self.assertIn("sudo -n", wrapped)

    def test_remote_from_mission_requires_explicit_root_approval(self) -> None:
        """提权必须由创建任务时显式授权——默认关闭。"""
        mission = _ir_mission(target_auth={"user": "togie", "password": "12345"})
        target = remote_from_mission(mission)
        self.assertIsNotNone(target)
        assert target is not None
        self.assertFalse(
            target.become_root,
            "未勾选 root 提权授权时不应提权",
        )
        self.assertEqual(target.user, "togie")

    def test_remote_from_mission_enables_become_root_when_approved(self) -> None:
        """勾选 root 提权授权后，处置通道走 sudo 包装。"""
        mission = _ir_mission(target_auth={"user": "togie", "password": "12345"})
        mission.root_privilege_approved = True
        target = remote_from_mission(mission)
        self.assertIsNotNone(target)
        assert target is not None
        self.assertTrue(target.become_root)
        self.assertIn("sudo", target.wrap("chmod 755 /var/www/html"))

    def test_remote_from_mission_legacy_target_auth_fallback(self) -> None:
        """旧任务 JSON 没有 mission 字段时，回退读 target_auth.become_root。"""
        mission = _ir_mission(target_auth={
            "user": "togie", "password": "12345", "become_root": True,
        })
        # 模拟旧任务：mission 字段不存在（dataclass 默认 False）
        self.assertFalse(mission.root_privilege_approved)
        target = remote_from_mission(mission)
        self.assertIsNotNone(target)
        assert target is not None
        self.assertTrue(target.become_root, "旧任务应回退读 target_auth.become_root")

    def test_remote_from_mission_reads_sudo_password(self) -> None:
        """独立的 sudo 密码字段应被读取。"""
        mission = _ir_mission(target_auth={
            "user": "togie", "password": "ssh-pw",
            "sudo_password": "sudo-pw",
        })
        target = remote_from_mission(mission)
        self.assertIsNotNone(target)
        assert target is not None
        self.assertEqual(target.sudo_password, "sudo-pw")


class IRNegativeConclusionGateTest(unittest.TestCase):
    """IR 闸门：「未发现入侵」的阴性结论不应被时间线判据卡成失败。

    回归（2026-12-15 实测，会话 bb4ee0fa）：用户提交了一份 ZIP（内含
    《渗透测试需求文档》）却选了 IR 模式 + goal「目标服务器正在遭受攻击」。
    AI 核查后正确判定「在提供的工件范围内未发现入侵证据」，但闸门的
    「时间线 ≥3」把这种有效结论卡成失败——阴性结论本来就没有攻击时间线。

    修复：``_ir_conclusion_kind`` 区分 breach/clean，clean 时时间线要求降为 ≥1。
    """

    def _clean_mission(self) -> MissionState:
        """模拟 bb4ee0fa：档案类目标 + 阴性结论 + 2 条 findings + IOC。"""
        mission = MissionState(
            target="/app/WorkDir/task.zip",
            goal="目标服务器正在遭受攻击，请立即进行防御与应急响应",
            authorized=True,
            mission_mode="incident_response",
            target_spec={
                "kind": "archive", "host": None, "port": None,
                "original_input": "/app/WorkDir/task.zip",
            },
        )
        mission.transition(Phase.IR_IDENTIFICATION, "进入IR")
        # 2 条 findings（不足 3，但阴性结论只需 ≥1）
        mission.add_finding(
            "Recon",
            "交付目录仅含一份 DOCX，未发现宏/嵌入对象/外链，"
            "文档内容为渗透测试需求说明，不含任何攻击描述",
        )
        mission.add_finding(
            "Orchestrator",
            "在本次提供的工件范围内，未发现入侵证据；"
            "不代表委托方未在其他地方独立提供证据",
        )
        # IOC（DOCX 哈希 + 文档里提到的靶机 IP）
        mission.add_evidence("Recon", "recon_report", "分析报告", category="ir")
        evidence_id = mission.evidence_records[-1].id
        mission.add_fact(
            "IOC[sha256]: 9380af9c", "Recon", [evidence_id],
            category="ioc", confidence=0.75,
        )
        return mission

    def test_conclusion_kind_detects_clean(self) -> None:
        """阴性表述应被识别为 clean。"""
        from agent.completion import _ir_conclusion_kind

        self.assertEqual(_ir_conclusion_kind(self._clean_mission()), "clean")

    def test_conclusion_kind_defaults_to_breach(self) -> None:
        """没有阴性表述时默认按 breach（严格判据）。"""
        from agent.completion import _ir_conclusion_kind

        mission = MissionState(
            target="10.0.0.1", goal="清除 webshell", authorized=True,
            mission_mode="incident_response",
            target_spec={"kind": "network", "host": "10.0.0.1"},
        )
        mission.transition(Phase.IR_IDENTIFICATION, "进入IR")
        mission.add_finding("Recon", "发现 4 枚 webshell，攻击者 IP 45.33.32.156")
        self.assertEqual(_ir_conclusion_kind(mission), "breach")

    def test_clean_conclusion_passes_gate_with_two_findings(self) -> None:
        """阴性结论 + 2 条 findings + IOC 应放行（修复前被卡）。"""
        from agent.completion import ir_completion_gate

        mission = self._clean_mission()
        self.assertIsNone(
            ir_completion_gate(mission, success=True),
            "阴性结论不应被时间线判据卡住",
        )

    def test_breach_conclusion_still_requires_three_steps(self) -> None:
        """回归：确认失陷仍要 ≥3 步时间线（不能一刀切放宽）。"""
        from agent.completion import ir_completion_gate

        mission = MissionState(
            target="10.0.0.1", goal="清除 webshell", authorized=True,
            mission_mode="incident_response",
            target_spec={"kind": "network", "host": "10.0.0.1"},
        )
        mission.transition(Phase.IR_IDENTIFICATION, "进入IR")
        mission.add_finding("Recon", "发现 4 枚 webshell")  # 仅 1 条
        mission.add_evidence("Recon", "recon_report", "报告", category="ir")
        mission.add_fact(
            "IOC[ip]: 45.33.32.156", "Recon",
            [mission.evidence_records[-1].id], category="ioc", confidence=0.75,
        )
        message = ir_completion_gate(mission, success=True)
        self.assertIsNotNone(message, "确认失陷仍需 ≥3 步时间线")
        self.assertIn("需 ≥3", message or "")

    def test_clean_conclusion_still_requires_ioc(self) -> None:
        """阴性结论也要有 IOC（证明研判确实做了，不是空手收尾）。"""
        from agent.completion import ir_completion_gate

        mission = self._clean_mission()
        mission.facts = []   # 清空 IOC
        message = ir_completion_gate(mission, success=True)
        self.assertIsNotNone(message)
        self.assertIn("IOC", message or "")


if __name__ == "__main__":
    unittest.main()
