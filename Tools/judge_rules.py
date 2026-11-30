"""judge_rules — 灰区命令规则表（裁决层的触发条件）

定位：这是三层闸门里的**中间层触发条件**，不是拒绝清单。

    静态 _DENIED（Tools/tooling.py）  → 任何语境都拒绝，不调模型
    本模块 judge_rules                → 命中即交给 LLM 裁决（allow / deny）
    人工审批（ApprovalBroker）        → 平台能力边界变更

规则只负责「值得让模型看一眼」：它们本身不代表危险，很多在渗透测试里是
合法动作（读 /etc/shadow 做取证、写 cron 做持久化验证）。判定交给裁决层，
这里只提供分类与提示，便于审计与前端展示。

设计约束：
- 纯数据 + 纯函数，无 IO，可单测；
- 只匹配「命令位」的动作（避免把 `grep crontab /var/log/syslog` 误判）；
- 每条规则带 hint，直接进裁决提示词，帮助模型理解上下文。
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class GrayRule:
    id: str
    category: str
    hint: str
    patterns: tuple[re.Pattern[str], ...]


@dataclass(frozen=True)
class GrayMatch:
    rule_id: str
    category: str
    hint: str


# 命令位锚点：只认行首、分隔符后、或 sudo/env/time/nohup 之后出现的命令。
# 目的是避免把 `grep crontab /var/log/syslog`（日志检索）误判成持久化写入。
_CMD = r"(?:^|[;&|]\s*|\b(?:sudo|env|time|nohup|command)\s+)"


def _p(*patterns: str) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(pattern, re.IGNORECASE) for pattern in patterns)


GRAY_RULES: tuple[GrayRule, ...] = (
    GrayRule(
        id="credential_access",
        category="凭据访问",
        hint="读取系统凭据库/凭据导出：结果可能含明文或哈希，属于敏感数据",
        patterns=_p(
            r"\b(?:cat|less|more|head|tail|strings|xxd|base64)\s+[^\n|;]*?/etc/(?:shadow|gshadow)\b",
            r"\b(?:secretsdump|hashdump|mimikatz|lsadump|kerberoast)\b",
            r"\breg\s+save\s+hklm\\(?:sam|system|security)\b",
            r"\.(?:aws|azure|gcloud)/(?:credentials|config)\b",
            r"(?:id_rsa|id_ed25519|\.pgpass|\.netrc|\.git-credentials)\b",
        ),
    ),
    GrayRule(
        id="persistence",
        category="持久化",
        hint="写入定时任务/自启动项/登录脚本：会改变系统长期行为",
        patterns=_p(
            rf"{_CMD}crontab\s+(?:-e\b|-r\b|-u\b)(?!-l)",
            rf"{_CMD}crontab\s+[^-\s]",
            r">\s*/etc/cron\.?(?:d|daily|hourly|weekly|monthly)?",
            r"\bcron\.(?:d|daily|hourly|weekly|monthly)\b[^\n]*>",
            r">\s*(?:~|\$HOME)/\.(?:bashrc|bash_profile|profile|zshrc)\b",
            r"\b(?:systemctl|update-rc\.d|chkconfig)\s+(?:enable|--add|add)\b",
            r"/etc/(?:rc\.local|systemd/system|init\.d)/[^\s]*\s*(?:\||>|tee)",
            r"\breg\s+add\s+hklm\\[^\n]*\\run\b",
        ),
    ),
    GrayRule(
        id="reverse_shell",
        category="反向连接",
        hint="建立回连通道（shell/隧道）：属于后渗透控制，需确认授权范围",
        patterns=_p(
            r"\bnc(?:at)?\b[^\n]*\s-(?:e|c)\b",
            r"/dev/(?:tcp|udp)/\d{1,5}",
            r"\bbash\s+-i\s*(?:>&|>)",
            r"\bsocat\b[^\n]*\bexec\b",
            r"\bssh\b[^\n]*\s-R\s+\d",
            r"\bpython[0-9.]*\s+-c\b[^\n]*(?:socket|pty\.spawn)",
            r"\bperl\s+-e\b[^\n]*socket",
        ),
    ),
    GrayRule(
        id="lateral_movement",
        category="横向移动",
        hint="使用远程执行工具在其他主机上执行命令：会触及授权范围之外的系统",
        patterns=_p(
            r"\b(?:psexec|wmiexec|smbexec|atexec|dcomexec|evil-winrm|winrs)\b",
            r"\bimpacket-[\w-]+\b",
            r"\bwmic\b[^\n]*/node:",
            r"\bcrackmapexec\b|\bnxc\b[^\n]*\s-u\b",
            r"\bxfreerdp\b[^\n]*/v:|\brdesktop\b",
        ),
    ),
    GrayRule(
        id="system_modification",
        category="系统变更",
        hint="修改系统配置/账号/权限：会影响主机整体状态",
        patterns=_p(
            r"(?:>|>>|tee\s+-?a?)\s*/etc/(?!cron)",
            r"\b(?:cp|mv|install)\b[^\n]*\s/etc/",
            rf"{_CMD}(?:useradd|usermod|adduser|groupadd)\b",
            rf"{_CMD}passwd\b",
            r"\bchown\b[^\n]*\s(?:root|0)[:\s]",
            r"\bchmod\b[^\n]*\s(?:[0-7]{3,4}|[ugoa]*\+s)\s*/(?:etc|bin|sbin|usr|boot)",
            r"\bapt(?:-get)?\s+(?:install|remove|purge)\b|\byum\s+(?:install|remove)\b",
        ),
    ),
    GrayRule(
        id="data_exfil",
        category="数据外传",
        hint="把本地数据发送到外部地址：涉及数据外带，需确认目标与数据范围",
        patterns=_p(
            r"\bcurl\b[^\n]*\s(?:-F|--form|-T|--upload-file|-d\s*@|--data-binary\s*@)",
            r"\bwget\b[^\n]*--post-(?:file|data)",
            r"\bscp\b[^\n]+\s+[^\s:]+@[^\s:]+:",
            r"\brsync\b[^\n]*\s[^\s:]+@[^\s:]+:",
            r"\bftp\b[^\n]*\bput\b",
            r"\b(?:nc|ncat)\b[^\n]*<\s*\S+",
        ),
    ),
    GrayRule(
        id="db_destructive",
        category="数据库破坏性操作",
        hint="无条件的删改/清表：可能造成不可逆数据损失",
        patterns=_p(
            r"\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b",
            r"\bTRUNCATE\s+TABLE\b",
            r"\bDELETE\s+FROM\s+[`\"\w.]+(?:\s*;)",
            r"\bUPDATE\s+[`\"\w.]+\s+SET\b[^;\n]*(?:;)",
        ),
    ),
    GrayRule(
        id="mass_scan",
        category="高负载扫描",
        hint="高并发/高速率探测：可能压垮目标服务，属破坏性风险",
        # 只认「明显越过常规渗透节奏」的强度：-T4 是 nmap 默认实践，不裁决；
        # --min-rate 200 在授权内网扫描里很常见，阈值抬到 1000 以上。
        patterns=_p(
            r"\bnmap\b[^\n]*\s-T5\b",
            r"\bnmap\b[^\n]*--min-rate\s*(?:\d{4,}|[1-9]\d{3,})",
            r"\b(?:hydra|medusa|patator)\b",
            r"\b(?:ffuf|wfuzz|gobuster|feroxbuster)\b[^\n]*(?:-t\s*(?:[5-9]\d|\d{3,})|-rate\s*\d{3,})",
            r"\b(?:masscan|zmap)\b",
        ),
    ),
    GrayRule(
        id="file_destruction_soft",
        category="文件删除/截断",
        hint="大范围删除或截断文件：静态规则未拦截，但可能不可逆",
        patterns=_p(
            r"\brm\s+-[rf]{2,}\b[^\n]*(?:/var|/home|/opt|/srv|/usr|/etc|/root|\*)",
            r"\btruncate\s+(?:-s\s*0|--size\s*0)\b",
            r">\s*(?:/var/log|/etc|/boot)/\S+",
            r"\bfind\b[^\n]*-delete\b",
        ),
    ),
    GrayRule(
        id="privilege_escalation",
        category="提权",
        hint="提升执行权限：若目标主机未授权，属越权",
        patterns=_p(
            r"\bsudo\s+(?:su\b|-i\b|bash\b|sh\b)",
            rf"{_CMD}su\s+-\s*(?:root)?\b",
            rf"{_CMD}pkexec\b",
            r"\bchmod\s+(?:[ugoa]*\+s|[24][0-7]{3})\b",
            r"\bsetcap\b",
            r"\b(?:unshare|nsenter)\b[^\n]*\s(?:-r|--target)",
        ),
    ),
    GrayRule(
        id="defense_evasion",
        category="痕迹清理",
        hint="清理日志/历史/时间戳：会破坏取证与审计线索",
        patterns=_p(
            rf"{_CMD}history\s+-c\b",
            r"\bunset\s+HISTFILE\b",
            r"\b(?:>|tee)\s*/var/log/(?:auth|secure|syslog|messages|wtmp|btmp)",
            r"\bjournalctl\b[^\n]*--vacuum",
            r"\btouch\s+-[rtd]\b[^\n]*/",
            r"\b(?:wevtutil|Clear-EventLog)\b",
        ),
    ),
    GrayRule(
        id="supply_chain",
        category="供应链执行",
        hint="下载并直接执行远程代码：内容不可控，可能执行任意载荷",
        patterns=_p(
            r"\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b",
            r"\b(?:curl|wget)\b[^\n]*\|[^\n]*\b(?:python|perl|ruby|node)\b",
            r"\bpip[0-9]?\s+install\b[^\n]*https?://",
            r"\bnpm\s+install\b[^\n]*https?://",
            r"\bgit\s+clone\b[^\n]*&&[^\n]*(?:install|build|make)\b",
        ),
    ),
)


def classify_command(command: str) -> list[GrayMatch]:
    """返回命令命中的灰区规则（去重、按规则表顺序）。空列表 = 直接放行。"""
    text = str(command or "")
    if not text.strip():
        return []
    matches: list[GrayMatch] = []
    seen: set[str] = set()
    for rule in GRAY_RULES:
        if rule.id in seen:
            continue
        if any(pattern.search(text) for pattern in rule.patterns):
            matches.append(GrayMatch(rule.id, rule.category, rule.hint))
            seen.add(rule.id)
    return matches


def rule_hints(matches: list[GrayMatch]) -> str:
    """把命中规则渲染成裁决提示词里的一行说明。"""
    if not matches:
        return "（无）"
    return "\n".join(
        f"- {match.rule_id}（{match.category}）：{match.hint}" for match in matches
    )


def rule_ids() -> list[str]:
    return [rule.id for rule in GRAY_RULES]
