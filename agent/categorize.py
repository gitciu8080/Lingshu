"""评分制题型分类模块。

关键词作为弱证据（每命中 +1 分），文件内容信号权重更高（+5~+15 分）。
分类只产生一次正式结果写入 MissionState，Attack 不自行重新分类。
支持初始分类（initial）和后侦察二次分类（post_recon）。
"""
from __future__ import annotations

import re
import hashlib
from dataclasses import dataclass, field
from typing import Literal

from Tools.target import TargetKind, TargetSpec

# 短英文关键词（≤4 个 ASCII 字母）必须词边界匹配，防止 "ai" 命中
# "aicreate"、"des" 命中 "desktop" 等误报。
_SHORT_ASCII_KEYWORD_RE = re.compile(r"^[A-Za-z]{1,4}$")


def _keyword_matches(keyword: str, text: str) -> bool:
    """关键词匹配：短英文关键词按词边界，其余按子串。"""
    if _SHORT_ASCII_KEYWORD_RE.fullmatch(keyword):
        return re.search(rf"\b{re.escape(keyword)}\b", text) is not None
    return keyword in text

# ---------------------------------------------------------------------------
# 题型标识
# ---------------------------------------------------------------------------

CategoryName = Literal[
    "web", "pwn", "reverse", "crypto", "forensics",
    "malware", "ir", "mlps", "misc", "osint", "ai-ml", "unknown",
]

ALL_CATEGORIES: list[CategoryName] = [
    "web", "pwn", "reverse", "crypto", "forensics",
    "malware", "ir", "mlps", "misc", "osint", "ai-ml",
]

# 关键词权重（弱信号，每命中 +1）
_KEYWORD_WEIGHTS: dict[CategoryName, list[str]] = {
    "web": [
        "web", "http", "sqli", "xss", "ssrf", "csrf",
        "注入", "跨站", "请求伪造", "远程代码执行",
        "web 应用", "web application",
    ],
    "pwn": [
        "pwn", "rop", "溢出", "overflow", "heap", "shellcode",
        "二进制利用", "栈溢出", "堆利用", "格式化字符串",
        "rop 链", "ret2libc", "aslr", "nx", "canary",
        "binary exploitation",
    ],
    "reverse": [
        "reverse", "逆向", "反编译", "脱壳", "crackme",
        "reverse engineering", "ida", "ghidra", "汇编",
        "x86", "arm", "mips", "字节码", "unpack",
    ],
    "crypto": [
        "crypto", "密码", "加密", "cipher", "rsa", "aes",
        "encrypt", "decrypt", "公钥", "私钥", "哈希",
        "古典密码", "vigenere", "caesar", "des", "ecc",
    ],
    "forensics": [
        "forensics", "取证", "memory", "内存", "disk", "磁盘",
        "pcap", "网络包", "volatility", "autopsy",
        "镜像", "扇区", "stego", "隐写", "exif",
        "memory dump", "磁盘镜像",
    ],
    "mlps": [
        "等保测评", "等级保护测评", "等级保护", "等保三级", "等保二级",
        "gb/t 28448", "基线核查", "测评指标", "安全测评", "测评单元",
        "符合程度", "基线审计",
    ],
    "ir": [
        "应急响应", "incident response", "incident_response",
        "入侵", "溯源", "失陷", "webshell", "挖矿",
        "勒索", "持久化", "权限维持", "安全事件",
        "后门排查", "木马排查", "入侵排查", "异常登录",
        "横向移动", "攻击链还原", "事件响应",
    ],
    "malware": [
        "malware", "恶意软件", "sandbox", "病毒", "木马",
        "c2", "后门", "勒索软件", "pe 文件", "dll",
        "进程注入", "malware analysis",
    ],
    "misc": [
        "misc", "杂项", "linux 提权", "bash", "python jail",
        "dns", "编码", "games", "沙箱逃逸",
        "pyjail", "bashjail", "rf", "sdr",
    ],
    "osint": [
        "osint", "开源情报", "geolocation", "定位",
        "social media", "图片定位", "元数据",
        "whois", "subdomain",
    ],
    "ai-ml": [
        "ai", "机器学习", "adversarial ml", "llm attack",
        "prompt injection", "模型窃取", "对抗样本",
        "model poisoning",
    ],
}

# 文件类型检测信号（强信号，高分值）
# 注意：ELF 特征不在此表 —— ELF 是 pwn 与 reverse 的共同载体，归属需按
# "是否伴随远程服务线索" 条件判定（见 _attribute_elf_signals）。
_FILE_TYPE_SIGNALS: dict[str, list[str]] = {
    "reverse": ["Mach-O", "PE32", "DEX", "Java class", "WASM", "APK"],
    "forensics": ["pcap", "pcapng", "tcpdump", "PCAP", "PCAPNG"],
    "malware": ["PE32+", "Microsoft executable"],
    "misc": ["Python script", "ASCII text"],
}

# ELF 文件特征（file 魔法输出片段与扩展名）：单独收集后条件归属。
_ELF_FILE_TYPE_SIGNALS: list[str] = [
    "ELF", "executable, x86", "LSB executable", "ELF 64-bit",
]
_ELF_EXTENSIONS: list[str] = [".elf"]

# 远程服务连接线索：nc/ncat host port、host:port 连接提示等。
# CTF 惯例：pwn 题（二进制利用）会提供远程服务；逆向题只给单文件。
_REMOTE_SERVICE_RE = re.compile(
    r"\bnc(?:at)?\s+[a-z0-9.\-]+\s+\d{1,5}\b"          # nc 1.2.3.4 8888
    r"|\b(?:telnet|ssh|连接|攻击)\s*(?:远程|目标)?\s*[a-z0-9.\-]+:\d{1,5}\b"
    r"|\bremote\s+(?:service|server|instance)\b"
    r"|(?:远程|remote)[^\n]{0,12}(?:服务器|服务|地址|端口)"
    r"|[a-z0-9.\-]+:\d{4,5}\s*(?:端口|连接)",
    re.IGNORECASE,
)

# ELF 存在时的辅助偏置（弱于文件信号）。libc/ld 附件是 ret2libc 类
# pwn 题的标志性提供物，权重与文件信号持平。
_PWN_BIAS_RE = re.compile(r"\blibc\b|\bld-linux\b|\bld\.[-\w]*linux|ret2libc", re.IGNORECASE)
_REVERSE_BIAS_RE = re.compile(
    r"\bupx\b|packed|加壳|脱壳|\blicense\b|\bkeygen\b|注册码|序列号|crackme",
    re.IGNORECASE,
)

# 文件类型信号权重
_FILE_SIGNAL_WEIGHT = 10
# ELF 辅助偏置权重：libc 偏置 = 文件信号级；加壳/注册类偏置 = 弱偏置
_ELF_PWN_BIAS_WEIGHT = 10
_ELF_REVERSE_BIAS_WEIGHT = 6

# 扩展名强信号：独立于题面文本，文件类型证据优先于弱关键词
# （.elf 已移入 _ELF_EXTENSIONS 条件归属）
_EXTENSION_SIGNALS: dict[str, list[str]] = {
    "reverse": [".exe", ".dll", ".apk", ".dex", ".class", ".wasm", ".so", ".ko"],
    "forensics": [
        ".pcap", ".pcapng", ".raw", ".img", ".dd", ".mem", ".vmem",
        ".dmp", ".lime", ".hiber", ".hpak", ".vmss", ".vmsn",
    ],
    "crypto": [".pem", ".key", ".cer", ".crt", ".asc", ".gpg"],
    "misc": [".py", ".js", ".sh", ".jar", ".tar", ".zip", ".gz"],
}

# 文件名关键词权重
_FILENAME_WEIGHT = 5

# 目标类型默认分类
_TARGET_KIND_DEFAULTS: dict[TargetKind, list[CategoryName]] = {
    "network": ["unknown"],    # 网络目标不预设 web
    "archive": ["unknown"],
    "single_file": ["unknown"],
    "directory": ["unknown"],
}


# ---------------------------------------------------------------------------
# CategoryDecision
# ---------------------------------------------------------------------------


@dataclass
class CategoryDecision:
    """题型分类决策 — 单一事实来源。

    Attrs:
        primary: 主要题型。
        secondary: 候选次要题型列表。
        confidence: 置信度 (0-1)。
        scores: 每个候选题型得分。
        evidence: 分类证据列表。
        stage: 分类阶段（initial / post_recon / manual）。
    """

    primary: CategoryName
    secondary: list[CategoryName] = field(default_factory=list)
    confidence: float = 0.0
    scores: dict[str, float] = field(default_factory=dict)
    evidence: list[str] = field(default_factory=list)
    stage: Literal["initial", "post_recon", "manual"] = "initial"

    @property
    def selected(self) -> list[CategoryName]:
        """返回所有应加载 Skill 的题型列表（primary + secondary）。"""
        result = [self.primary] if self.primary != "unknown" else []
        for cat in self.secondary:
            if cat not in result:
                result.append(cat)
        return result


@dataclass(frozen=True)
class ReconSignal:
    """从 Recon 原文中确定性提取、可写入 Fact 的结构化信号。"""

    category: CategoryName
    content: str
    score: float
    confidence: float


@dataclass
class ReclassificationResult:
    """二次分类提案及系统接受/拒绝结果。"""

    candidate: CategoryDecision
    accepted: bool
    reason: str
    signals: list[ReconSignal] = field(default_factory=list)
    evidence_fingerprint: str = ""


# ---------------------------------------------------------------------------
# 分类函数
# ---------------------------------------------------------------------------


def _attribute_elf_signals(
    scores: dict[str, float],
    evidence: list[str],
    *,
    elf_hits: list[str],
    context_text: str,
    source: str = "",
    weight: float = _FILE_SIGNAL_WEIGHT,
) -> None:
    """ELF 证据的条件归属：伴随远程服务线索 → pwn，否则 → reverse。

    CTF 惯例：pwn 题（二进制利用）在 ELF 之外还会提供 nc/远程服务地址；
    逆向题通常只给一个可执行文件。辅助偏置：libc/ld 附件偏 pwn，
    加壳/license/序列号特征偏 reverse（仅在 ELF 证据存在时生效）。
    """
    if not elf_hits:
        return
    lowered = context_text.lower()
    if _REMOTE_SERVICE_RE.search(lowered):
        scores["pwn"] = scores.get("pwn", 0) + weight
        evidence.append(f"{source}ELF 信号且含远程服务线索 → pwn: {'、'.join(elf_hits)}")
    else:
        scores["reverse"] = scores.get("reverse", 0) + weight
        evidence.append(f"{source}ELF 信号（无远程服务线索）→ reverse: {'、'.join(elf_hits)}")
    if _PWN_BIAS_RE.search(lowered):
        scores["pwn"] = scores.get("pwn", 0) + _ELF_PWN_BIAS_WEIGHT
        evidence.append(f"{source}libc/ld 附件特征偏置 → pwn +{_ELF_PWN_BIAS_WEIGHT}")
    if _REVERSE_BIAS_RE.search(lowered):
        scores["reverse"] = scores.get("reverse", 0) + _ELF_REVERSE_BIAS_WEIGHT
        evidence.append(f"{source}加壳/注册类特征偏置 → reverse +{_ELF_REVERSE_BIAS_WEIGHT}")


def classify(
    target_spec: TargetSpec,
    goal: str,
    manifest: dict | None = None,
) -> CategoryDecision:
    """根据目标 + 用户任务目标执行初始题型分类。

    Args:
        target_spec: 结构化目标。
        goal: 用户的任务目标（必须使用真实 goal，不使用写死的默认值）。
        manifest: 可选的解压清单（用于文件类型信号匹配）。

    Returns:
        CategoryDecision，stage="initial"。
    """
    scores: dict[str, float] = {c: 0.0 for c in ALL_CATEGORIES}
    evidence: list[str] = []

    goal_lower = goal.lower()

    # ── 1. 关键词匹配（弱信号，短英文关键词按词边界） ──
    for cat, keywords in _KEYWORD_WEIGHTS.items():
        hits = 0
        for kw in keywords:
            if _keyword_matches(kw, goal_lower):
                hits += 1
        if hits > 0:
            scores[cat] += hits * 1.0
            evidence.append(f"goal 关键词命中 {cat}: {hits} 个")

    # ── 2. 文件名关键词（如果存在；同样按词边界）──
    if target_spec.original_path is not None:
        fname = target_spec.original_path.name.lower()
        for cat, keywords in _KEYWORD_WEIGHTS.items():
            if any(_keyword_matches(kw, fname) for kw in keywords):
                scores[cat] += _FILENAME_WEIGHT
                evidence.append(f"文件名命中 {cat}: {target_spec.original_path.name}")

    # ── 3. 目标类型基础分 ──
    defaults = _TARGET_KIND_DEFAULTS.get(target_spec.kind, ["unknown"])
    if "unknown" not in defaults and all(scores.get(c, 0) == 0 for c in ALL_CATEGORIES):
        for cat in defaults:
            if cat != "unknown":
                scores[cat] += 0.5
        evidence.append(f"目标类型默认: {target_spec.kind} → {defaults}")

    # ── 4. 文件内容/扩展名信号（如果有 manifest；强证据优先于题面弱关键词） ──
    if manifest:
        manifest_text = str(manifest).lower()
        for cat, signals in _FILE_TYPE_SIGNALS.items():
            for signal in signals:
                if signal.lower() in manifest_text:
                    scores[cat] += _FILE_SIGNAL_WEIGHT
                    evidence.append(f"文件信号命中 {cat}: {signal}")
                    break
        # ELF 证据条件归属（pwn 需远程服务线索，纯 ELF 归 reverse）
        elf_hits = [
            signal for signal in _ELF_FILE_TYPE_SIGNALS
            if signal.lower() in manifest_text
        ] + [
            ext for ext in _ELF_EXTENSIONS if ext in manifest_text
        ]
        _attribute_elf_signals(
            scores, evidence,
            elf_hits=elf_hits,
            context_text=f"{goal_lower} {manifest_text}",
            source="文件信号：",
        )
        # 扩展名强信号（独立于题面文本，文件类型证据优先）。
        # 例外：libc/ld 运行时附件的 .so 是 pwn 题提供物而非逆向对象，
        # 出现 libc 偏置特征时 .so 不再给 reverse 加分。
        libc_attachment = bool(_PWN_BIAS_RE.search(manifest_text))
        for cat, extensions in _EXTENSION_SIGNALS.items():
            for ext in extensions:
                if ext in manifest_text:
                    if ext == ".so" and libc_attachment:
                        evidence.append("扩展名 .so 为 libc 运行时附件，不计 reverse")
                        break
                    scores[cat] += _FILE_SIGNAL_WEIGHT
                    evidence.append(f"扩展名信号命中 {cat}: {ext}")
                    break

    # ── 5. 确定 primary ──
    if all(v == 0 for v in scores.values()):
        return CategoryDecision(
            primary="unknown",
            secondary=[],
            confidence=0.0,
            scores={},
            evidence=["无匹配信号，无法确定题型"],
            stage="initial",
        )

    # 按得分降序排序
    ranked = sorted(scores.items(), key=lambda x: (-x[1], x[0]))
    primary = ranked[0][0] if ranked[0][1] > 0 else "unknown"
    max_score = ranked[0][1] if ranked else 0
    total_score = sum(v for v in scores.values() if v > 0)

    # 置信度 = max_score / total_score（被归一化到 0-1）
    if total_score > 0:
        confidence = round(min(max_score / total_score, 1.0), 2)
    else:
        confidence = 0.0

    # secondary：得分 >= max_score * 0.6 的非 primary 题型
    secondary: list[CategoryName] = []
    for cat, sc in ranked[1:]:
        if sc >= max_score * 0.6 and sc > 1.0:
            secondary.append(cat)  # type: ignore[arg-type]

    # 得分太低的 unknown → 降低置信度
    if primary == "unknown" or max_score < 2.0:
        confidence = max(confidence - 0.3, 0.0)

    return CategoryDecision(
        primary=primary,
        secondary=secondary,
        confidence=confidence,
        scores={k: v for k, v in scores.items() if v > 0},
        evidence=evidence,
        stage="initial",
    )


def reclassify(
    previous: CategoryDecision,
    recon_evidence: list[str],
    new_signals: dict[str, float] | None = None,
) -> CategoryDecision:
    """基于侦察证据二次分类。

    Args:
        previous: 初始分类结果。
        recon_evidence: 侦察发现的证据文本列表。
        new_signals: 新增题型→得分映射（可选）。

    Returns:
        更新后的 CategoryDecision，stage="post_recon"。
    """
    scores = dict(previous.scores)
    evidence = list(previous.evidence)

    # 合并新信号
    if new_signals:
        for cat, sc in new_signals.items():
            scores[cat] = scores.get(cat, 0) + sc
            evidence.append(f"Recon 信号: {cat} +{sc}")

    # Recon 证据中的关键词弱匹配（短英文关键词按词边界）
    all_text = " ".join(recon_evidence).lower()
    for cat, keywords in _KEYWORD_WEIGHTS.items():
        hits = sum(1 for kw in keywords if _keyword_matches(kw, all_text))
        if hits > 0:
            scores[cat] = scores.get(cat, 0) + hits * 0.5
            if hits >= 2:
                evidence.append(f"Recon 关键词命中 {cat}: {hits} 个")

    # Recon 证据中的文件魔法强信号（ELF/PE/PCAP 等，优先于弱关键词）
    for cat, signals in _FILE_TYPE_SIGNALS.items():
        for signal in signals:
            if signal.lower() in all_text:
                scores[cat] = scores.get(cat, 0) + _FILE_SIGNAL_WEIGHT
                evidence.append(f"Recon 文件信号命中 {cat}: {signal}")
                break

    # ELF 证据条件归属（pwn 需远程服务线索，纯 ELF 归 reverse）
    elf_hits = [signal for signal in _ELF_FILE_TYPE_SIGNALS if signal.lower() in all_text]
    if elf_hits:
        _attribute_elf_signals(
            scores, evidence,
            elf_hits=elf_hits,
            context_text=f"{all_text} {' '.join(recon_evidence)}",
            source="Recon ",
        )

    # 重新排名
    if all(v == 0 for v in scores.values()):
        return CategoryDecision(
            primary="unknown",
            secondary=[],
            confidence=0.0,
            scores={},
            evidence=evidence,
            stage="post_recon",
        )

    ranked = sorted(scores.items(), key=lambda x: (-x[1], x[0]))
    primary = ranked[0][0] if ranked[0][1] > 0 else "unknown"
    max_score = ranked[0][1] if ranked else 0
    total_score = sum(v for v in scores.values() if v > 0)

    confidence = round(min(max_score / total_score, 1.0), 2) if total_score else 0.0

    secondary: list[CategoryName] = []
    for cat, sc in ranked[1:]:
        if sc >= max_score * 0.6 and sc > 1.0:
            secondary.append(cat)  # type: ignore[arg-type]

    return CategoryDecision(
        primary=primary,
        secondary=secondary,
        confidence=confidence,
        scores={k: v for k, v in scores.items() if v > 0},
        evidence=evidence,
        stage="post_recon",
    )


def extract_recon_signals(recon_evidence: list[str]) -> list[ReconSignal]:
    """从本轮 Recon 报告提取少量可验证强信号，不做开放式语义推断。"""
    text = "\n".join(str(item) for item in recon_evidence if str(item).strip())
    lowered = text.lower()
    signals: list[ReconSignal] = []
    seen: set[tuple[str, str]] = set()

    def add(category: CategoryName, content: str, score: float, confidence: float) -> None:
        key = (category, content)
        if key not in seen:
            seen.add(key)
            signals.append(ReconSignal(category, content, score, confidence))

    for category, patterns in _FILE_TYPE_SIGNALS.items():
        for pattern in patterns:
            if pattern.lower() in lowered:
                add(
                    category,  # type: ignore[arg-type]
                    f"Recon 工具输出确认文件类型信号：{pattern}",
                    float(_FILE_SIGNAL_WEIGHT),
                    0.95,
                )
                break

    # ELF 证据条件归属：报告同时出现 ELF 与远程服务连接线索 → pwn 强信号；
    # 纯 ELF（无远程）→ reverse 强信号。
    for pattern in _ELF_FILE_TYPE_SIGNALS:
        if pattern.lower() in lowered:
            has_remote = bool(_REMOTE_SERVICE_RE.search(lowered))
            owner: CategoryName = "pwn" if has_remote else "reverse"
            suffix = "且含远程服务连接线索" if has_remote else "（无远程服务线索）"
            add(
                owner,
                f"Recon 工具输出确认 ELF 文件{suffix}：{pattern}",
                float(_FILE_SIGNAL_WEIGHT),
                0.95,
            )
            break

    # HTTP 状态行、响应头和结构化侦察结论中的“协议: HTTP”都属于协议级
    # 证据，比题面中的普通“web/http”关键词可靠。报告通常会把 curl 原始
    # 响应压缩成 Markdown 表格，不能只依赖 ``HTTP/1.1 200`` 这一种写法。
    http_match = re.search(r"\bHTTP/[12](?:\.\d)?\s+\d{3}\b", text, re.IGNORECASE)
    header_match = re.search(r"\b(?:server|content-type):\s*[^\r\n]+", text, re.IGNORECASE)
    protocol_field_match = re.search(
        r"(?:^|\n)[^\n]*(?:协议|protocol)[^\n]{0,100}\bhttps?\b",
        text,
        re.IGNORECASE,
    )
    if http_match or header_match or protocol_field_match:
        value = (
            http_match.group(0) if http_match else
            "HTTP 响应头" if header_match else
            "结构化侦察结论中的 HTTP 协议"
        )
        add("web", f"Recon 工具输出确认 Web 协议响应：{value}", 8.0, 0.9)

    # 密码材料和抓包/内存格式补充信号；仅匹配明确格式名，不把泛化词当事实。
    for token in ("RSA PUBLIC KEY", "BEGIN PUBLIC KEY", "BEGIN RSA PRIVATE KEY"):
        if token.lower() in lowered:
            add("crypto", f"Recon 工具输出确认密码材料：{token}", 8.0, 0.9)
            break
    for token in ("pcapng", "tcpdump capture file", "crash dump", "memory dump"):
        if token in lowered:
            add("forensics", f"Recon 工具输出确认取证格式：{token}", 10.0, 0.95)
            break
    return signals


def evaluate_reclassification(
    previous: CategoryDecision,
    recon_evidence: list[str],
    *,
    seen_evidence_fingerprints: set[str] | None = None,
) -> ReclassificationResult:
    """对一批全新 Recon 证据执行一次可审计的分类接受判定。

    初始分类是已知题型时，新题型必须至少领先旧题型 5 分；初始 unknown
    则只需出现置信度不低于 0.55 的明确新类别。相同证据批不会重复计分。
    """
    normalized = "\n".join(str(item).strip() for item in recon_evidence if str(item).strip())
    fingerprint = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    if seen_evidence_fingerprints and fingerprint in seen_evidence_fingerprints:
        return ReclassificationResult(
            candidate=previous,
            accepted=False,
            reason="本批 Recon 证据已评估，拒绝重复计分",
            evidence_fingerprint=fingerprint,
        )

    signals = extract_recon_signals(recon_evidence)
    structured_scores: dict[str, float] = {}
    for signal in signals:
        structured_scores[signal.category] = (
            structured_scores.get(signal.category, 0.0) + signal.score
        )
    candidate = reclassify(previous, recon_evidence, structured_scores)

    if candidate.primary == previous.primary:
        return ReclassificationResult(
            candidate=candidate,
            accepted=False,
            reason="新增证据未改变主题型",
            signals=signals,
            evidence_fingerprint=fingerprint,
        )
    candidate_score = float(candidate.scores.get(candidate.primary, 0.0))
    previous_score = float(candidate.scores.get(previous.primary, 0.0))
    strong_new_signal = any(
        signal.category == candidate.primary and signal.confidence >= 0.9
        for signal in signals
    )
    if previous.primary == "unknown":
        accepted = candidate.primary != "unknown" and (
            candidate.confidence >= 0.55 or strong_new_signal
        )
    else:
        # pwn 与 reverse 共享 ELF 特征、易互混，翻盘领先门槛放宽为 3 分。
        lead = 3.0 if {previous.primary, candidate.primary} == {"pwn", "reverse"} else 5.0
        accepted = (
            candidate.confidence >= 0.55
            and candidate_score >= previous_score + lead
            and strong_new_signal
        )
    reason = (
        f"接受新分类 {previous.primary} → {candidate.primary}："
        f"confidence={candidate.confidence:.2f}, score={candidate_score:.1f}"
        if accepted else
        f"拒绝分类变化 {previous.primary} → {candidate.primary}："
        "新分类未同时满足置信度、领先分差和强证据要求"
    )
    return ReclassificationResult(
        candidate=candidate,
        accepted=accepted,
        reason=reason,
        signals=signals,
        evidence_fingerprint=fingerprint,
    )


# ────────────────────────────────────────────────────────────────
# 验证闭环：Attack 报告中的结构化 PoC 块提取
# ────────────────────────────────────────────────────────────────

_VERIFY_BLOCK_RE = re.compile(r"```verify\s*\n(.*?)```", re.DOTALL)


def extract_verify_block(report: str) -> dict | None:
    """从 Attack 报告提取 ```verify``` 块，返回验证闭环所需的结构。

    块格式（ATTACK.md 报告规范约定）::

        ```verify
        command: curl -s http://target/?id=1' --max-time 10
        expected: SQL syntax
        expected: mysql
        ```

    返回 {replay_command, expected_lines, expected_fingerprint}；无块或
    缺 command 返回 None。expected_fingerprint 为归一化期望行的
    sha256 前 16 位（报告/审计用）；实际匹配采用子串包含判定
    （时变输出下严格哈希不可行）。
    """
    if not isinstance(report, str):
        return None
    match = _VERIFY_BLOCK_RE.search(report)
    if not match:
        return None
    command_lines: list[str] = []
    expected_lines: list[str] = []
    for raw in match.group(1).splitlines():
        line = raw.strip()
        low = line.lower()
        if low.startswith("command:"):
            command_lines.append(line[len("command:"):].strip())
        elif low.startswith("expected:"):
            expected_lines.append(line[len("expected:"):].strip())
    command = "\n".join(part for part in command_lines if part)
    if not command:
        return None
    expected_lines = [line for line in expected_lines if len(line) >= 4]
    normalized = "\n".join(expected_lines)
    fingerprint = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]
    return {
        "status": "unverified",
        "replay_command": command,
        "expected_lines": expected_lines,
        "expected_fingerprint": fingerprint,
    }


def verify_output_matches(stdout: str, expected_lines: list[str]) -> bool:
    """判定重放输出是否覆盖全部期望关键行（子串包含，大小写不敏感）。

    无期望行时仅要求命令成功执行（由调用方结合 returncode 判定）。
    """
    if not expected_lines:
        return True
    haystack = (stdout or "").lower()
    return all(line.lower() in haystack for line in expected_lines)


# ────────────────────────────────────────────────────────────────
# 应急响应：报告文本中的 IOC 确定性提取
# ────────────────────────────────────────────────────────────────

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)"
    r"+(?:com|net|org|cn|io|top|xyz|info|ru|su|tk|ml|ga|cf|pw|cc)\b")
# 排除内网/本机噪音：IOC 应指向外部基础设施
_IOC_IP_EXCLUDE = {"127.0.0.1", "0.0.0.0", "255.255.255.255"}


def extract_iocs(report: str, *, limit: int = 20) -> list[dict]:
    """从专家报告文本提取 IOC（域名/IP/哈希），确定性正则不调 LLM。

    返回 [{type, value}]，去重、排除本机/内网地址，最多 limit 条。
    SHA256 优先于 SHA1/MD5（长哈希是短哈希的超集，独立命中时才报短哈希）。
    """
    if not isinstance(report, str) or not report:
        return []
    found: list[dict] = []
    seen: set[str] = set()

    def _push(kind: str, value: str) -> None:
        if value.lower() not in seen and len(found) < limit:
            seen.add(value.lower())
            found.append({"type": kind, "value": value})

    sha256 = {m.group(0).lower() for m in _SHA256_RE.finditer(report)}
    sha1 = {m.group(0).lower() for m in _SHA1_RE.finditer(report)}
    for match in _SHA256_RE.finditer(report):
        _push("sha256", match.group(0))
    for match in _SHA1_RE.finditer(report):
        if match.group(0).lower() not in sha256:
            _push("sha1", match.group(0))
    for match in _MD5_RE.finditer(report):
        value = match.group(0).lower()
        if value not in sha256 and value not in sha1:
            _push("md5", match.group(0))
    for match in _IPV4_RE.finditer(report):
        value = match.group(0)
        if value in _IOC_IP_EXCLUDE or value.startswith(("10.", "192.168.", "172.")):
            continue
        _push("ip", value)
    for match in _DOMAIN_RE.finditer(report):
        _push("domain", match.group(0))
    return found


# ────────────────────────────────────────────────────────────────
# 资产台账：侦察报告中的结构化资产提取（内网 IP 是资产本体，不做私网排除）
# ────────────────────────────────────────────────────────────────

# nmap 正常输出行：`80/tcp   open  http        2.4.49`
_NMAP_PORT_RE = re.compile(
    r"^\s*(\d{1,5})/(tcp|udp)\s+open[^\n]*?(?:([a-zA-Z][\w.-]*)\s*(?:\([^\n]*\))?)?$",
    re.MULTILINE)
# nmap 主机行：`Nmap scan report for host (10.0.0.5)` 或 `for 10.0.0.5`
_NMAP_HOST_RE = re.compile(
    r"Nmap scan report for (?:([\w.-]+) \()?((?:\d{1,3}\.){3}\d{1,3})\)?")
# httpx 风格行：`http://10.0.0.5:8080 [200] [登录页] [nginx]`
_HTTPX_RE = re.compile(
    r"(https?://([A-Za-z0-9.\-]+)(?::(\d{1,5}))?)(?:/[^\s]*)?\s*"
    r"\[(\d{3})\](?:\s*\[([^\]]+)\])?(?:\s*\[([^\]]+)\])?")
# 报告表格行：`| 10.0.0.5 | 8080 | http | 登录页 |`（专家常把输出压成表格）
_TABLE_ROW_RE = re.compile(
    r"\|\s*((?:\d{1,3}\.){3}\d{1,3}|[\w.-]+)\s*\|\s*(\d{1,5})\s*\|\s*"
    r"(https?|http|ssh|ftp|smtp|dns|mysql|redis|rdp|telnet|[\w-]{2,20})\s*\|")
_HOSTNAME_PORT_RE = re.compile(
    r"\b((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|net|org|cn|io|top|xyz|internal|local|corp|lan)):(\d{1,5})\b")
_RESOLVED_HOST_RE = re.compile(
    r"\b([\w.-]+)\s*[(（]\s*((?:\d{1,3}\.){3}\d{1,3})\s*[)）]")
_SERVICE_BY_PORT = {80: "http", 443: "https", 22: "ssh", 21: "ftp",
                    3389: "rdp", 3306: "mysql", 6379: "redis", 23: "telnet",
                    8000: "http", 8080: "http", 8443: "https"}


def extract_assets(reports, *, limit: int = 100) -> list[dict]:
    """从侦察/测绘报告文本提取资产（host+port+service），确定性正则。

    与 IOC 相反：内网/私网 IP 正是资产本体，不做排除。返回
    [{host, port, service}]，按 (host.lower(), port) 去重，host 不带端口。
    """
    if isinstance(reports, str):
        reports = [reports]
    if not reports:
        return []
    found: list[dict] = []
    seen: set[tuple[str, int | None]] = set()

    def _push(host: str, port: int | None, service: str) -> None:
        host = str(host or "").strip().rstrip(".").lower()
        if not host or len(host) < 3 or len(found) >= limit:
            return
        try:
            port_value = int(port) if port else None
        except (TypeError, ValueError):
            port_value = None
        if port_value is not None and not (0 < port_value <= 65535):
            port_value = None
        key = (host, port_value)
        if key in seen:
            return
        seen.add(key)
        found.append({
            "host": host, "port": port_value,
            "service": str(service or "").strip()[:60] or
            (_SERVICE_BY_PORT.get(port_value, "") if port_value else ""),
        })

    for report in reports:
        if not isinstance(report, str) or not report:
            continue
        text = report[:120_000]
        # 1) nmap：主机行建立 host 上下文，其后紧随的端口行归属该主机
        current_host = ""
        for line in text.splitlines():
            host_match = _NMAP_HOST_RE.search(line)
            if host_match:
                current_host = (host_match.group(2) or host_match.group(1) or "").lower()
                if current_host:
                    _push(current_host, None, "")
                continue
            port_match = _NMAP_PORT_RE.match(line)
            if port_match and current_host:
                _push(current_host, port_match.group(1),
                      port_match.group(3) or "")
        # 2) httpx 风格行
        for match in _HTTPX_RE.finditer(text):
            _push(match.group(2), match.group(3) or
                  (80 if str(match.group(1)).startswith("http:") else 443),
                  "http" if str(match.group(1)).startswith("http:") else "https")
        # 3) 主机名:端口
        for match in _HOSTNAME_PORT_RE.finditer(text):
            _push(match.group(1), match.group(2), "")
        # 4) 主机名(解析 IP) ——以解析 IP 为主键、主机名为 service 备注
        for match in _RESOLVED_HOST_RE.finditer(text):
            _push(match.group(2), None, match.group(1))
        # 5) 报告表格行
        for match in _TABLE_ROW_RE.finditer(text):
            _push(match.group(1), match.group(2), match.group(3))
    return found


# ────────────────────────────────────────────────────────────────
# 等保测评：判定行确定性提取（mlps）
# ────────────────────────────────────────────────────────────────

_VERDICT_RE = re.compile(
    r"^\s*(?:\d+[.、)]?\s*)?(?:\*\*)?([\u4e00-\u9fff\w()（）/\-—]{2,40}?)"
    r"(?:\*\*)?\s*[:：]\s*(?:\*)?(符合|基本符合|部分符合|不符合)(?:\*)?"
    r".{0,160}$", re.MULTILINE)


def extract_verdicts(report: str, *, limit: int = 60) -> list[dict]:
    """从等保核查报告提取测评单元判定行 → [{content}]（确定性正则）。

    匹配『单元名: 判定词』结构（判定词限 符合/基本符合/部分符合/不符合），
    排除明显否定语境（"不符合要求，判定为符合"类句子按最后出现的判定词记）。
    """
    if not isinstance(report, str) or not report:
        return []
    found: list[dict] = []
    seen: set[str] = set()
    for match in _VERDICT_RE.finditer(report[:120_000]):
        unit = match.group(1).strip().strip("*")
        verdict_word = match.group(2)
        line = match.group(0).strip()[:200]
        if not unit or unit in seen:
            continue
        seen.add(unit)
        found.append({
            "unit": unit, "verdict": verdict_word,
            "content": f"测评判定[{unit}]: {verdict_word}（{line}）",
        })
        if len(found) >= limit:
            break
    return found


# ── 端点抽取（资产 → 端点层）──
# 资产台账只回答"哪台机器开了什么端口"，发现回连不到具体 URL。这里从报告里
# 确定性抽出「协议/主机/端口/方法/路径/状态码/标题/参数」，供端点台账使用。
# 只认高置信度形态（绝对 URL、METHOD /path），避免把正文里的普通斜杠当端点。

_ENDPOINT_URL_RE = re.compile(
    r"(?P<scheme>https?)://(?P<host>[A-Za-z0-9][A-Za-z0-9._-]{1,253})"
    r"(?::(?P<port>\d{1,5}))?"
    r"(?P<path>/[^\s\"'<>\)\]\}]*)?",
)
_ENDPOINT_METHOD_RE = re.compile(
    r"\b(?P<method>GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+"
    r"(?P<path>/[^\s\"'<>\)\]\}]*)",
)
_ENDPOINT_STATUS_RE = re.compile(r"\[(?P<status>[1-5]\d{2})\]")
_ENDPOINT_TITLE_RE = re.compile(r"\[(?P<title>[^\[\]]{1,80})\]")


def _endpoint_params(path: str) -> list[str]:
    if "?" not in path:
        return []
    query = path.split("?", 1)[1]
    names: list[str] = []
    for pair in query.split("&"):
        name = pair.split("=", 1)[0].strip()
        if name and name not in names:
            names.append(name)
    return names[:40]


_FILE_SUFFIXES = frozenset({
    "zip", "tar", "gz", "tgz", "bz2", "xz", "7z", "rar", "jar", "apk", "dex",
    "png", "jpg", "jpeg", "gif", "bmp", "pdf", "docx", "doc", "xlsx", "pptx",
    "txt", "md", "json", "csv", "log", "bin", "elf", "exe", "dll", "so",
    "pcap", "pcapng", "e01", "raw", "dmp", "vmdk", "iso", "py", "sh",
})


def _host_looks_valid(host: str, *, reject_file_names: bool = False) -> bool:
    host = (host or "").strip()
    if not host:
        return False
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        return True
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}", host):
        return False
    # challenge.zip 这种附件名同样满足域名形态；只在兜底主机（任务目标）上
    # 排除常见文件后缀——报告里的绝对 URL 是显式主机，不受此限。
    if reject_file_names and host.rsplit(".", 1)[1].lower() in _FILE_SUFFIXES:
        return False
    return True


def extract_endpoints(
    reports: list[str],
    *,
    default_host: str = "",
    limit: int = 200,
) -> list[dict]:
    """从报告文本中抽取端点记录（按 host/port/method/path 去重）。

    Args:
        default_host: 相对路径（``METHOD /path``）缺主机时使用——单目标任务的
            目标主机。不像主机的值（附件名、目录）会被忽略。
    """
    found: list[dict] = []
    seen: set[tuple[str, int | None, str, str]] = set()
    fallback_host = (
        default_host.strip().lower()
        if _host_looks_valid(default_host, reject_file_names=True)
        else ""
    )

    def _add(
        host: str, port: int | None, path: str, method: str,
        scheme: str, status: int | None, title: str,
    ) -> None:
        host = host.strip().lower()
        if not _host_looks_valid(host):
            return
        path = (path or "/").split("#", 1)[0][:600] or "/"
        method = (method or "GET").upper()
        key = (host, port, method, path)
        if key in seen:
            return
        seen.add(key)
        found.append({
            "host": host,
            "port": port,
            "scheme": scheme or "http",
            "path": path,
            "method": method,
            "status": status,
            "title": title[:200],
            "params": _endpoint_params(path),
        })

    for report in reports:
        for line in str(report or "").splitlines():
            status_match = _ENDPOINT_STATUS_RE.search(line)
            status = int(status_match.group("status")) if status_match else None
            title = ""
            if status_match:
                # httpx/gobuster 惯例：状态码后的第一个方括号是页面标题
                tail = line[status_match.end():]
                title_match = _ENDPOINT_TITLE_RE.search(tail)
                if title_match:
                    candidate = title_match.group("title").strip()
                    if candidate and not candidate.isdigit():
                        title = candidate

            for match in _ENDPOINT_URL_RE.finditer(line):
                port = int(match.group("port")) if match.group("port") else None
                _add(
                    match.group("host"), port, match.group("path") or "/",
                    "GET", match.group("scheme"), status, title,
                )

            for match in _ENDPOINT_METHOD_RE.finditer(line):
                _add(
                    fallback_host, None, match.group("path"),
                    match.group("method"), "http", status, title,
                )

            if len(found) >= limit:
                return found[:limit]
    return found[:limit]


# ---------------------------------------------------------------------------
# C2 候选（WebShell / 持久控制点）
# ---------------------------------------------------------------------------

# 与 Attack.select_antsword_tools 共用同一套判定，避免两处关键词漂移。
_WEBSHELL_TERMS = (
    "webshell", "web shell", "antsword", "蚁剑", "shell_id", "shell 密码",
    "behinder", "冰蝎", "godzilla", "哥斯拉", "一句话", "大马", "小马", "菜刀",
)
_WEBSHELL_NEGATION_RE = re.compile(
    r"(?:未发现|未检测到|没有|不存在|缺少|无|no|not found)"
    r"[^\n。；;]{0,24}(?:web\s*shell|webshell|antsword|蚁剑|shell_id|behinder|冰蝎|godzilla|哥斯拉|菜刀)",
    re.IGNORECASE,
)
# 可执行 Web 脚本；只作为弱证据，最终仍要求路径/标题/参数命中特征。
_WEB_EXEC_SUFFIXES = (
    ".php", ".phtml", ".php5", ".jsp", ".jspx", ".asp", ".aspx", ".ashx", ".cgi", ".do",
)
_SHELL_PATH_HINTS = (
    "shell", "cmd", "exec", "upload", "conn", "backdoor", "spy",
    "webshell", "antsword", "behinder", "godzilla", "caidao", "菜刀",
)


def webshell_terms_present(text: str) -> bool:
    """文本里是否存在 WebShell/持久控制线索（剔除“未发现 webshell”这类否定）。"""
    lowered = str(text or "").lower()
    if not lowered:
        return False
    cleaned = _WEBSHELL_NEGATION_RE.sub("", lowered)
    return any(term in cleaned for term in _WEBSHELL_TERMS)


def _endpoint_url(endpoint: dict) -> str:
    host = str(endpoint.get("host") or "").strip()
    if not host:
        return ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    scheme = str(endpoint.get("scheme") or "http")
    port = endpoint.get("port")
    default_port = (scheme == "http" and port == 80) or (
        scheme == "https" and port == 443
    )
    port_part = f":{port}" if port and not default_port else ""
    path = str(endpoint.get("path") or "/")
    return f"{scheme}://{host}{port_part}{path}"


def _endpoint_shell_reason(endpoint: dict) -> str:
    """端点自身的 WebShell 特征；只看路径/标题/参数里的 shell 关键词。

    仅凭 ``.php`` 之类的扩展名不足以判定（普通网站满地都是），扩展名只在
    关联证据也命中 WebShell 线索时作为补充说明。
    """
    path = str(endpoint.get("path") or "").lower()
    title = str(endpoint.get("title") or "").lower()
    params = " ".join(str(item) for item in (endpoint.get("params") or [])).lower()
    blob = f"{path} {title} {params}"
    hints = [hint for hint in _SHELL_PATH_HINTS if hint in blob]
    if hints:
        return "路径/标题命中特征：" + "、".join(hints[:3])
    return ""


def _text_blocks(mission: dict) -> list[dict]:
    """把证据/发现/攻击链统一成 {id, text, source}，供 WebShell 线索扫描。"""
    blocks: list[dict] = []
    for item in mission.get("evidence_records") or []:
        blocks.append({
            "id": str(item.get("id") or ""),
            "text": str(item.get("summary") or ""),
            "source": str(item.get("source") or ""),
        })
    for index, item in enumerate(mission.get("findings") or []):
        blocks.append({
            "id": f"finding:{index + 1}",
            "text": str(item.get("report") or ""),
            "source": str(item.get("source") or ""),
        })
    for index, item in enumerate(mission.get("attack_chain") or []):
        blocks.append({
            "id": f"chain:{index + 1}",
            "text": str(item.get("report") or ""),
            "source": str(item.get("service") or item.get("cve") or ""),
        })
    return blocks


def _mission_default_host(mission: dict) -> str:
    spec = mission.get("target_spec") or {}
    host = str(spec.get("host") or "").strip()
    if host:
        return host
    target = str(mission.get("target") or "").strip()
    if "://" in target:
        target = target.split("://", 1)[1]
    return target.split("/", 1)[0].split(":", 1)[0]


def extract_c2_candidates(mission: dict, *, limit: int = 50) -> list[dict]:
    """从端点与报告文本推导“可发起 C2 控制”的持久控制点候选。

    两条来源：
    1) 端点记录——路径/标题/参数命中 shell 特征，或该端点关联的证据文本含
       WebShell 线索；
    2) 证据/发现/攻击链文本——含 WebShell 线索时提取其中的 URL；提不到 URL
       的保留为“需手动填写”的条目（url 为空）。

    只做启发式排序，不做授权判定；范围与动作合法性由 Tools.C2 在动作层强制。
    """
    endpoints = mission.get("endpoints") or []
    blocks = _text_blocks(mission)
    shell_blocks = {
        block["id"]: block for block in blocks if webshell_terms_present(block["text"])
    }
    candidates: list[dict] = []
    seen_urls: set[str] = set()

    def _push(item: dict) -> None:
        url = str(item.get("url") or "")
        if url:
            if url in seen_urls:
                return
            seen_urls.add(url)
        elif any(c.get("id") == item.get("id") and not c.get("url") for c in candidates):
            return
        candidates.append(item)

    for endpoint in endpoints:
        evidence_ids = [str(ref) for ref in (endpoint.get("evidence_ids") or [])]
        linked = [shell_blocks[ref] for ref in evidence_ids if ref in shell_blocks]
        reason = _endpoint_shell_reason(endpoint)
        if not reason and not linked:
            continue
        if not reason:
            path = str(endpoint.get("path") or "").lower()
            reason = (
                "可执行 Web 脚本 + 关联证据含 WebShell 线索"
                if path.endswith(_WEB_EXEC_SUFFIXES)
                else "关联证据包含 WebShell 线索"
            )
        _push({
            "id": str(endpoint.get("id") or f"ep:{_endpoint_url(endpoint)}"),
            "url": _endpoint_url(endpoint),
            "host": str(endpoint.get("host") or ""),
            "port": endpoint.get("port"),
            "path": str(endpoint.get("path") or ""),
            "method": str(endpoint.get("method") or "GET"),
            "title": str(endpoint.get("title") or "")[:200],
            "reason": reason,
            "source": str(endpoint.get("source") or ""),
            "evidence_ids": evidence_ids,
            "excerpt": (linked[0]["text"][:200] if linked else ""),
        })
        if len(candidates) >= limit:
            return candidates

    default_host = _mission_default_host(mission)
    for block in shell_blocks.values():
        found = extract_endpoints(
            [block["text"]], default_host=default_host, limit=10,
        )
        if found:
            for endpoint in found:
                _push({
                    "id": f"{block['id']}:{_endpoint_url(endpoint)}",
                    "url": _endpoint_url(endpoint),
                    "host": str(endpoint.get("host") or ""),
                    "port": endpoint.get("port"),
                    "path": str(endpoint.get("path") or ""),
                    "method": str(endpoint.get("method") or "GET"),
                    "title": str(endpoint.get("title") or "")[:200],
                    "reason": "证据文本中的 WebShell 线索",
                    "source": block["source"],
                    "evidence_ids": [block["id"]],
                    "excerpt": block["text"][:200],
                })
        else:
            _push({
                "id": block["id"],
                "url": "",
                "host": "",
                "port": None,
                "path": "",
                "method": "",
                "title": "",
                "reason": "证据包含 WebShell 线索，但未提取到 URL（请手动填写）",
                "source": block["source"],
                "evidence_ids": [block["id"]],
                "excerpt": block["text"][:200],
            })
        if len(candidates) >= limit:
            break
    return candidates[:limit]
