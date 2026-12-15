#!/usr/bin/env python3
"""灵枢：基于 AgentScope 2.x 的多智能体授权安全测试入口。

v0.2.0 数据流:
  parse_target() → prepare_workspace() → initial_classify()
  → Brain(含分类结果) → Orchestrator(根据 kind 路由 Recon/Triage)
  → post_recon_classify() → 创建 Attack(动态加载 Skill) → Writeup
"""
from __future__ import annotations

import argparse  # 命令行参数解析
import asyncio  # 异步事件循环，驱动整个多智能体任务
import json  # 审批方案选择协议与结构化消息解析
import logging  # 日志记录（Summary 报告等收尾阶段的异常追溯）
import os  # 环境变量与路径操作
import re  # 从最终证据中提取 CVE 等标题特征
import shutil
import time  # 冷事实摘要防抖（time.monotonic）
import subprocess
import sys  # 修改模块搜索路径，确保能 import 本目录下的包
import tempfile
import uuid  # CLI 模式任务级 mission_id 生成
import zipfile
from html import unescape
from datetime import datetime
from collections.abc import Callable  # 回调类型注解
from dataclasses import replace
from pathlib import Path  # 跨平台路径对象
from types import SimpleNamespace  # resume 分支重建分类决策轻量对象
from typing import Any  # 通用任意类型注解

# 将本文件所在目录加入模块搜索路径，
# 这样无论从哪里启动 main.py 都能正确导入 config / LLM / agent 等兄弟模块。
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from agentscope.message import UserMsg  # AgentScope 用户消息封装
from agentscope.types import ReplyFinishedReason

from core.config import RuntimeConfig  # 运行时配置（API Key、超时等，从环境变量读取）
from core.auth import get_user_role  # 用户角色查询（模型池作用域）
from core.model_bindings import (  # 用户级 Agent 模型分工（角色 → 供应商/模型）
    get_agent_model_bindings,
    resolve_role_models,
)
from core.intel_config import get_intel_keys  # 资产测绘引擎凭据
from LLM.model import (  # 创建 LLM 模型实例（供应商目录驱动）
    QwenModelUnavailableError,
    clear_session_token_total,
    create_model,
    create_vision_model,
    get_session_token_total,
    resolve_qwen_model,
    set_usage_context,
)
from core.TaskState import MissionState, MissionStore, Phase  # 任务状态、持久化存储、阶段枚举
from core.session_runner import (  # 常驻会话容器与回合复用判定
    MissionRuntime,
    runtime_matches_disk,
)
from agent.Analysis import create_analysis_agent  # 漏洞研判专家（纯推理）
from Tools.archive import safe_extract, SafeExtractError  # 安全解压（防路径穿越等）
from agent.Attack import close_attack_agent, create_attack_agent  # 攻击手 Agent（分析 + 利用）
from agent.Brain import create_brain_agent  # 战略规划 Agent
from agent.categorize import (  # 题型自动分类与 Recon 后二次分类
    ALL_CATEGORIES,
    CategoryDecision,
    classify,
    evaluate_reclassification,
)
from agent.Orchestrator import create_orchestrator_agent  # 战术调度核心 Agent
from agent.Captain import create_fast_captain_agent  # 快速模式指挥官（fast）
from agent.Detect import DETECT_EXPERT, create_detect_agent
from agent.Hunt import HUNT_EXPERT, create_hunt_agent
from agent.Recon import (
    create_artifact_triage_agent,  # 文件/归档目标的侦察（triage）Agent
    create_network_recon_agent,  # 网络目标侦察 Agent
)
from agent.Summary import SUMMARY_EXPERT, create_summary_agent  # 对话总结与报告 Agent
from agent.verification import verification_report_section
from agent.Reserve import close_reverse_agent, create_reverse_agent  # 逆向分析 Agent（IDA MCP）
from agent.ScopeAuditor import create_scope_auditor_agent  # IP 授权审核 Agent
from agent.experts import (
    ANALYSIS_EXPERT,
    REVERSE_EXPERT,
    SCOPE_AUDITOR_EXPERT,
    attack_expert_name,
    build_expert_assignments,
)
from Tools.Plan import (  # Brain 计划登记工具
    create_add_plan_tool,
    create_submit_plan_tool,
    push_plan_update,
)
from Tools.Report import (  # 任务总结 Markdown 规范化与 PDF 报告生成
    generate_mission_pdf,
    prepare_mission_report_markdown,
)
from Tools.ScopeRegistry import ScopeRegistry  # 动态授权范围注册表
from Tools.KnowledgeBase import build_retrieval_request, get_rag_service
from Tools.AgenticMemory import get_experience_hint  # P0-C：Brain 规划前注入历史经验
from Tools.tool_catalog import get_tool_catalog
from Tools.target import TargetSpec, normalize_target  # 目标规范化
from agent.context import (  # 内部 Agent 的统一 Offloader/ContextConfig/角色状态
    context_tier_scale,
    build_agent_context_config,
    build_role_agent_state,
)
from core.workspace_service import get_workspace_service  # Workspace v2 生命周期
from Tools.tooling import (  # 流式获取 Agent 回复并转发事件
    AgentMaxIterationsError,
    LazyAgent,
    ToolJSONValidationError,
    bind_action_lifecycle_handler,
    bind_agent_tasks,
    bind_expert_roster,
    bind_process_tracker,
    bind_tool_json_failure_handler,
    cancel_agent_tasks,
    reset_agent_tasks,
    reset_action_lifecycle_handler,
    reset_expert_roster,
    reset_process_tracker,
    reset_tool_json_failure_handler,
    run_interruptible_agent_reply,
    run_expert_reply_with_continuation,
    run_verification_command,
    stream_agent_reply,
)
from Tools.fingerprint import (
    MAX_ACTION_RETRIES,
    classify_failure,
    compute_tool_signature,
    has_success_signal,
)


# ── 工作目录规划 ──
# 所有网络任务的工作目录统一放在本文件同级目录下的 WorkDir/ 中，
# 文件/归档任务则在其下按「文件名_sha256前12位」建立独立子目录。
_WORKDIR_ROOT = Path(__file__).resolve().parent / "WorkDir"

# Summary 报告 PDF 输出目录（与 api.py 的 .Reports 保持一致）
_SUMMARY_REPORTS_DIR = Path(__file__).resolve().parent / ".Reports"
_SUMMARY_REPORTS_DIR.mkdir(parents=True, exist_ok=True)

logger = logging.getLogger(__name__)


# 肯定的审批答复（其余一律视为拒绝，安全默认）
_APPROVAL_YES = {"y", "yes", "ok", "approve", "approved", "是", "批准", "同意"}

# 用户任务描述中的明确目标声明。它只用于补充本次任务的初始授权范围；
# Agent 从扫描结果、页面内容等运行时证据中发现的新地址，仍必须走 ScopeAuditor。
_DECLARED_TARGET_LABEL = re.compile(
    r"(?:目标\s*(?:服务器|主机|地址|域名|IP|信息|资产|环境)?\s*[:：]|"
    r"(?:靶机|服务器|主机|域名)\s*(?:地址|信息)?\s*[:：]|"
    r"\b(?:ip|host|hostname)\s*[:：]|\bssh\s*(?:连接|地址))",
    re.IGNORECASE,
)
_DECLARED_URL = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_DECLARED_HOST_PORT = re.compile(
    r"(?<![\w.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}:\d{1,5}(?!\d)",
)
_DECLARED_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_DECLARED_HOSTNAME = re.compile(
    r"(?<![\w.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}(?![\w.-])",
)

_CATEGORY_TITLES = {
    "web": "Web 安全",
    "pwn": "二进制利用",
    "reverse": "逆向分析",
    "crypto": "密码分析",
    "forensics": "数字取证",
    "malware": "恶意代码分析",
    "misc": "综合安全",
    "osint": "开源情报",
    "ai-ml": "AI 安全",
}


def build_mission_title(
    category: str,
    target_kind: str,
    goal: str,
    plan: str,
    mission_mode: str = "",
) -> str:
    """Generate a concise title without exposing the concrete target."""
    # 应急响应优先按任务模式命名：IR 的 primary 分类通常仍是 web/forensics，
    # 只按分类命名会得到"Web 安全 - 权限获取"，与"入侵排查/处置"语义不符。
    if mission_mode == "incident_response":
        context = f"{goal}\n{plan[:6000]}".lower()
        ir_intent = next(
            (
                label for signals, label in (
                    (("清除", "删除", "根除", "webshell", "后门", "木马"), "入侵清除"),
                    (("加固", "补丁", "修复", "整改"), "加固修复"),
                    (("研判", "溯源", "入侵者", "攻击者", "时间线"), "入侵溯源"),
                    (("取证", "日志", "镜像", "流量"), "取证分析"),
                )
                if any(signal in context for signal in signals)
            ),
            "安全事件排查",
        )
        return f"应急响应 - {ir_intent}"
    context = f"{goal}\n{plan[:6000]}".lower()
    resolved_category = category
    if resolved_category == "unknown":
        category_signals = {
            "web": ("http", "web", "网站", "接口", "路由", "目录枚举"),
            "pwn": ("pwn", "rop", "栈溢出", "堆利用", "二进制利用"),
            "reverse": ("逆向", "反编译", "ida", "ghidra", "crackme"),
            "crypto": ("密码", "解密", "rsa", "aes", "cipher"),
            "forensics": ("取证", "pcap", "内存镜像", "磁盘镜像", "隐写"),
            "malware": ("恶意软件", "木马", "勒索", "c2", "沙箱分析"),
            "osint": ("开源情报", "osint", "whois", "地理定位"),
            "ai-ml": ("提示注入", "模型", "llm", "机器学习"),
        }
        resolved_category = next(
            (
                name
                for name, signals in category_signals.items()
                if any(signal in context for signal in signals)
            ),
            "unknown",
        )

    category_title = _CATEGORY_TITLES.get(resolved_category)
    if category_title is None:
        category_title = {
            "network": "网络安全",
            "archive": "文件分析",
            "single_file": "文件分析",
            "directory": "代码审计",
        }.get(target_kind, "安全测试")

    intent_signals = (
        (("渗透", "渗透测试", "安全评估"), "渗透测试评估"),
        (("web shell", "webshell", "命令执行"), "权限获取"),
        (("提权", "权限提升"), "权限提升"),
        (("源码审计", "代码审计"), "代码审计"),
        (("解密", "密钥", "明文"), "密钥恢复"),
        (("逆向", "反编译", "程序分析"), "程序分析"),
        (("取证", "证据", "流量分析"), "证据提取"),
        (("漏洞", "验证", "利用"), "漏洞验证"),
        (("flag", "获取 flag"), "Flag 获取"),
    )
    def resolve_intent(source: str) -> str | None:
        return next(
            (
                label
                for signals, label in intent_signals
                if any(signal in source for signal in signals)
            ),
            None,
        )

    intent = resolve_intent(goal.lower()) or resolve_intent(plan.lower()) or "安全分析"
    return f"{category_title} - {intent}"


def prefix_session_title(session_id: str, title: str) -> str:
    """Prefix a title with a stable, compact session identifier."""
    return f"[{session_id[:8]}] {title}" if session_id else title


def build_final_mission_title(mission: MissionState) -> str:
    """Build a more specific title from the completed mission evidence."""
    category = str((mission.category_decision or {}).get("primary") or "unknown")
    target_kind = str((mission.target_spec or {}).get("kind") or "")
    reports = [mission.summary]
    reports.extend(str(item.get("report") or "") for item in mission.findings)
    reports.extend(
        f"{item.get('objective', '')} {item.get('report', '')} {item.get('cve', '')}"
        for item in mission.attack_chain
    )
    evidence = "\n".join(reports).lower()
    detail_signals = (
        (("sql注入", "sql 注入", "sql injection", "sqli"), "SQL 注入"),
        (("模板注入", "ssti"), "模板注入"),
        (("命令执行", "remote code execution", "rce"), "命令执行"),
        (("文件上传", "upload"), "文件上传"),
        (("任意文件读取", "目录穿越", "path traversal", "lfi"), "文件读取"),
        (("反序列化", "deserialization"), "反序列化"),
        (("身份绕过", "认证绕过", "auth bypass"), "认证绕过"),
        (("ssrf", "请求伪造"), "SSRF"),
        (("jwt",), "JWT 安全"),
        (("xxe",), "XXE"),
        (("xss", "跨站"), "XSS"),
        (("栈溢出", "堆溢出", "buffer overflow"), "内存破坏"),
        (("rop", "ret2libc"), "ROP 利用"),
        (("解密", "密钥恢复", "decrypt"), "密钥恢复"),
        (("隐写", "stego"), "隐写分析"),
        (("流量分析", "pcap"), "流量取证"),
    )
    detail = next(
        (
            label
            for signals, label in detail_signals
            if any(signal in evidence for signal in signals)
        ),
        None,
    )
    if detail is None:
        cve = re.search(r"cve-\d{4}-\d+", evidence, re.IGNORECASE)
        if cve:
            detail = cve.group(0).upper()
    base_title = build_mission_title(
        category, target_kind, mission.goal, evidence, mission.mission_mode,
    )
    category_title, _, initial_intent = base_title.partition(" - ")
    detail = detail or initial_intent
    if mission.success and mission.flag:
        outcome = "Flag 获取成功"
    elif mission.success:
        outcome = "验证成功"
    else:
        outcome = "任务未完成"
    return prefix_session_title(
        mission.session_id,
        f"{category_title} - {detail} - {outcome}",
    )

# 各角色 ReAct 最大迭代数（按目标类型）。
# 这只是单次 Agent 回复的防失控上限，不限制任务的调度次数或工具调用次数。
_ROLE_BASE_BUDGET = {
    "network": {"recon": 26, "attack": 28, "reserve": 22, "brain": 16, "hunt": 26, "detect": 22, "captain": 24},
    "archive": {"recon": 22, "attack": 28, "reserve": 28, "brain": 16, "hunt": 32, "detect": 26, "captain": 22},
    "single_file": {"recon": 16, "attack": 24, "reserve": 24, "brain": 14, "hunt": 24, "detect": 20, "captain": 20},
    "directory": {"recon": 22, "attack": 28, "reserve": 26, "brain": 16, "hunt": 30, "detect": 26, "captain": 22},
}

_ITER_BUDGET_MIN, _ITER_BUDGET_MAX = 12, 40
# 快速模式指挥官单独上限：一次回复里要反复 spawn/check/收尾，专家干得越久
# 消耗越多轮。8734a1cf（pwdFree 堆题）在 15 轮上限下被 max_iters 掐死——
# 4 次派工里有 7 次 check_experts 轮询，预算被"等专家"吃掉。
_ITER_BUDGET_MAX_CAPTAIN = 48
# 取证类角色（hunt/detect）单独放宽上限：大型应急响应要把日志/进程/网络/文件
# 清单都翻一遍，40 轮在大目录取证里不够用。
_FORENSIC_ROLES = frozenset({"hunt", "detect"})
_ITER_BUDGET_MAX_FORENSIC = 60
# 应急响应整体加成：蓝队主线要覆盖研判→遏制→根除→恢复四段
_IR_ITER_BONUS = 8

# 思考级别对单次 ReAct 最大迭代数的叠加修正。
_THINKING_ITER_ADJUST = {"low": -4, "min": 8, "max": 16}


def _max_react_iters(
    kind: str,
    role: str,
    complexity: str = "complex",
    plan_items: int = 0,
    thinking: str = "min",
    *,
    plan_cap: int | None = None,
) -> int:
    """按目标类型、任务复杂度、计划规模和思考级别计算单次 ReAct 最大迭代数。

    thinking（模型 Low/Min/Max 档位）叠加固定修正：Low -4 / Min +8 / Max +16；
    本值不构成行动或工具预算。

    ``plan_cap``：计划项加成上限（默认 simple 4 / complex 8）。取证类角色传更大的
    值，让"计划多的大任务"真的能换到更多轮，而不是 8 项之后就不涨。
    """
    role_table = _ROLE_BASE_BUDGET.get(kind, _ROLE_BASE_BUDGET["directory"])
    # 防御性兜底：角色漏配时不要 KeyError 炸掉整个任务
    base = role_table.get(role, role_table.get("recon", 20))
    cap = plan_cap if plan_cap is not None else (4 if complexity == "simple" else 8)
    plan_bonus = min(plan_items, cap)
    thinking_adjust = _THINKING_ITER_ADJUST.get(str(thinking).lower(), 0)
    if complexity == "simple":
        base = max(_ITER_BUDGET_MIN, int(base * 0.65))
        upper = 24
    elif role in _FORENSIC_ROLES:
        upper = _ITER_BUDGET_MAX_FORENSIC
    elif role == "captain":
        upper = _ITER_BUDGET_MAX_CAPTAIN
    else:
        upper = _ITER_BUDGET_MAX
    return max(_ITER_BUDGET_MIN, min(upper, base + plan_bonus + thinking_adjust))


def _forensic_iters(
    role: str,
    kind: str,
    complexity: str,
    plan_items: int,
    thinking: str,
    mission_mode: str,
) -> int:
    """取证类角色（hunt/detect）的迭代预算。

    在通用公式之上：计划项加成上限抬到 12（大型取证宁可多翻），
    应急响应再加 _IR_ITER_BONUS 轮，上限受 _ITER_BUDGET_MAX_FORENSIC 约束。
    """
    budget = _max_react_iters(
        kind, role, complexity, plan_items, thinking=thinking, plan_cap=12,
    )
    if mission_mode == "incident_response":
        budget += _IR_ITER_BONUS
    return min(_ITER_BUDGET_MAX_FORENSIC, max(_ITER_BUDGET_MIN, budget))


def _mission_complexity(
    target_spec: TargetSpec,
    goal: str,
    manifest: dict | None,
    category_decision: CategoryDecision,
) -> str:
    """仅依据启动时可观察信号划分 simple/complex 两档。"""
    file_count = int((manifest or {}).get("file_count", 0) or 0)
    total_bytes = int((manifest or {}).get("total_bytes", 0) or 0)
    complex_signals = (
        target_spec.kind in {"archive", "directory"}
        or file_count > 3
        or total_bytes > 10 * 1024 * 1024
        or len(category_decision.secondary) > 0
        or category_decision.confidence < 0.55
        or len(goal) > 300
    )
    return "complex" if complex_signals else "simple"


def _category_dict(decision: CategoryDecision) -> dict[str, Any]:
    return {
        "primary": decision.primary,
        "secondary": decision.secondary,
        "confidence": decision.confidence,
        "scores": decision.scores,
        "evidence": decision.evidence,
        "stage": decision.stage,
    }


def _extract_brain_category_review(text: str) -> tuple[str, str] | None:
    """从 Brain 正文中提取可选的分类复核建议，不把自然语言猜测当成决策。"""
    proposed = re.search(r"(?:proposed_category|建议题型|提议题型)\s*[:：]\s*([\w-]+)", text, re.I)
    if not proposed:
        return None
    category = proposed.group(1).strip().lower()
    reason_match = re.search(r"(?:reason|依据|理由)\s*[:：]\s*(.+?)(?:\n|$)", text, re.I)
    reason = reason_match.group(1).strip()[:1200] if reason_match else "Brain 未提供结构化依据"
    return category, reason


def _review_brain_category(
    mission: MissionState,
    current: CategoryDecision,
    plan_text: str,
) -> CategoryDecision:
    """由 Orchestrator 确认 Brain 的题型建议；Brain 无权直接改写正式分类。"""
    review = _extract_brain_category_review(plan_text)
    if review is None:
        return current
    proposed, reason = review
    allowed = set(ALL_CATEGORIES) | {"unknown"}
    accepted = (
        proposed in allowed
        and proposed != current.primary
        and (current.primary == "unknown" or proposed in set(current.secondary))
    )
    mission.record(
        "Orchestrator",
        "brain_category_review_accepted" if accepted else "brain_category_review_rejected",
        previous=current.primary,
        proposed=proposed,
        reason=reason,
    )
    if not accepted:
        return current
    updated = CategoryDecision(
        primary=proposed,  # type: ignore[arg-type]
        secondary=[item for item in current.secondary if item != proposed],
        confidence=max(current.confidence, 0.6 if current.primary == "unknown" else current.confidence),
        scores=dict(current.scores),
        evidence=[*current.evidence, f"Brain 复核建议：{reason}"],
        stage="manual",
    )
    mission.category_decision = _category_dict(updated)
    mission.category_history.append({
        "stage": "brain_review",
        "previous": _category_dict(current),
        "candidate": _category_dict(updated),
        "accepted": True,
        "reason": reason,
    })
    return updated


def _capability_preflight(
    mission_mode: str,
    target_spec: TargetSpec,
    category: str,
) -> dict[str, Any]:
    """启动前检查角色所需系统能力，返回 ready/degraded/blocked 供 Brain 规划回退。"""
    role = "recon" if target_spec.kind == "network" or mission_mode == "hybrid_taskbook" else "triage"
    categories = {"recon", "web"} if role == "recon" else {
        "forensics", "reverse", "mobile", "misc"
    }
    available = get_tool_catalog().for_role(role, categories=categories)
    ids = [str(item["id"]) for item in available]
    if role == "recon":
        required = "recon/web 网络侦察命令"
        blocked = not bool(ids)
    else:
        required = f"{category or '通用'} 本地分析命令"
        blocked = not bool(ids)
    # scoped_shell/本地分析函数仍可能可用，因此缺少目录命令先标记 degraded，
    # 交由 Brain 规划替代路径；只有执行工具本身拒绝时才由 Orchestrator 终止动作。
    status = "degraded" if blocked else "ready"
    return {
        "status": status,
        "role": role,
        "required": required,
        "available": ids[:40],
        "message": (
            f"未检测到 {required}，必须改用已注册的基础工具或安全收尾。"
            if blocked else f"已检测到 {len(ids)} 个可用能力。"
        ),
    }


def _commit_recon_reclassification(
    mission: MissionState,
    previous: CategoryDecision,
    report: str,
    source: str,
):
    """提交首轮 Recon Evidence/Facts，并返回系统接受后的正式分类。"""
    evidence = mission.add_evidence(
        source,
        "recon_report",
        report,
        category=previous.primary,
        confidence=previous.confidence,
    )
    result = evaluate_reclassification(
        previous,
        [report],
        seen_evidence_fingerprints={
            str(item.get("evidence_fingerprint") or "")
            for item in mission.category_history
        },
    )
    # 已授权网络目标已被 Recon 证实为 HTTP/HTTPS 服务时，它就是当前任务的
    # 主攻击面。附件中的 DEX/APK/ELF 等只是辅助分析材料（例如客户端、SDK、
    # 上传源码），不得仅凭文件类型信号把 Web 主线改判为 reverse/pwn。
    # 这条护栏只依赖协议级 Web 信号，既不把任意 TCP 服务误判成 Web，也不会
    # 阻止后续将 reverse/pwn 作为 secondary Skill 加载。
    target_kind = str((mission.target_spec or {}).get("kind") or "")
    has_http_evidence = any(signal.category == "web" for signal in result.signals)
    web_network_guard_applied = bool(
        mission.authorized
        and target_kind == "network"
        and has_http_evidence
    )
    # 应急响应（IR）例外：IR 的主线是"入侵排查/处置"，Web 只是入口面。
    # 此前护栏无条件把 primary 改成 web，导致 12 个 IR 会话 primary 全是 web，
    # 标题显示"Web 安全 - 权限获取"，Web 技能挂载压过 IR 技能。
    is_ir_mission = str(mission.mission_mode or "") == "incident_response"
    if web_network_guard_applied and is_ir_mission:
        candidate = result.candidate
        preserved_primary = (
            previous.primary if previous.primary in {"ir", "forensics"} else "ir"
        )
        secondary = [
            item
            for item in [candidate.primary, *candidate.secondary]
            if item not in {preserved_primary, "unknown"}
        ]
        result.candidate = CategoryDecision(
            primary=preserved_primary,
            secondary=list(dict.fromkeys(secondary)),
            confidence=candidate.confidence,
            scores=dict(candidate.scores),
            evidence=[
                *candidate.evidence,
                "分类护栏(IR): 已确认 HTTP/HTTPS，但应急响应主线保留为 "
                f"{preserved_primary}；web 仅作入口面辅分类",
            ],
            stage="post_recon",
        )
        result.accepted = True
        result.reason = (
            "IR 任务应用 Web 护栏例外：主分类保留 "
            f"{preserved_primary}，HTTP 面降为辅分类（Web 技能仍可加载）"
        )
    elif web_network_guard_applied:
        candidate = result.candidate
        auxiliary_categories = [
            category
            for category in [candidate.primary, *candidate.secondary]
            if category not in {"web", "unknown"}
        ]
        scores = dict(candidate.scores)
        scores["web"] = max(
            float(scores.get("web", 0.0)),
            max((float(score) for score in scores.values()), default=0.0) + 1.0,
        )
        result.candidate = CategoryDecision(
            primary="web",
            secondary=list(dict.fromkeys(auxiliary_categories)),
            confidence=1.0,
            scores=scores,
            evidence=[
                *candidate.evidence,
                "分类护栏: 已授权网络目标已确认 HTTP/HTTPS，Web 为主攻击面；附件类型仅作辅分类",
            ],
            stage="post_recon",
        )
        # 即使 previous 已是 web，也接受该决策以写入附件产生的辅分类；否则
        # final_decision 会沿用 previous，reverse/pwn 等辅助 Skill 无法被加载。
        result.accepted = True
        result.reason = (
            "应用 Web 网络主线护栏：已授权网络目标存在 HTTP/HTTPS 协议证据，"
            "主分类固定为 web；附件文件类型保留为辅分类"
        )
    for signal in result.signals:
        mission.add_fact(
            signal.content,
            source,
            [evidence.id],
            category=signal.category,
            confidence=signal.confidence,
        )
    history_entry = {
        "stage": "post_recon",
        "previous": _category_dict(previous),
        "candidate": _category_dict(result.candidate),
        "accepted": result.accepted,
        "reason": result.reason,
        "evidence_id": evidence.id,
        "evidence_fingerprint": result.evidence_fingerprint,
        "created_at": evidence.created_at,
        "web_network_guard_applied": web_network_guard_applied,
    }
    mission.category_history.append(history_entry)
    final_decision = result.candidate if result.accepted else previous
    mission.category_decision = _category_dict(final_decision)
    mission.record(
        "Orchestrator",
        "category_reclassified" if result.accepted else "category_reclassification_rejected",
        previous=previous.primary,
        current=final_decision.primary,
        candidate=result.candidate.primary,
        evidence_id=evidence.id,
        reason=result.reason,
    )
    mission.add_finding("Recon", report, evidence_id=evidence.id)  # 旧结构继续双写
    return final_decision, result, evidence


# ── Summary 报告（任务收尾阶段）──
# 报告阶段刻意放在任务终态固化之后：总结 Agent 失败/中断不得改变主任务结论。
# 会话事件在 run_mission 内统一收集（CLI/API 同源），不依赖 api.py 的 SQLite
# 持久化层，因此也天然规避了异步写入队列的竞速问题。
_SUMMARY_TRANSCRIPT_TYPES = {
    "", "message", "text_end", "user_message", "phase_change", "error",
    "approval_required", "approval_resolved", "tool_call_end", "flag_found",
    "mission_start", "mission_end", "nss_submit", "slab_submit", "plan_updated",
}


def _make_summary_collector(
    base_callback: Callable[[str, dict[str, Any]], None] | None,
    messages: list[dict],
) -> Callable[[str, dict[str, Any]], None]:
    """包装事件回调，同步收集用于 Summary 报告的会话事件。

    Agent 回复正文以 text_delta/thinking_delta 增量到达（正文累积发生在
    下游 api.py 回调的流缓冲区中），因此收集器必须自行累积增量，
    在 text_end/thinking_end 时以完整正文记录一条。系统事件（phase_change、
    plan_updated、expert_joined 等）的 content 参考 api.py 持久化规则做
    轻量映射，保证与历史 transcript 格式一致。
    """
    buffers: dict[str, list[str]] = {}
    buffer_sizes: dict[str, int] = {}
    stream_limit = max(
        16_384, int(os.getenv("LINGSHU_STREAM_BUFFER_MAX_CHARS", "1048576")),
    )
    transcript_limit = max(
        100_000, int(os.getenv("LINGSHU_SUMMARY_COLLECTOR_MAX_CHARS", "4000000")),
    )
    collected_chars = {"value": sum(len(str(item.get("content") or "")) for item in messages)}

    def append_message(item: dict[str, Any]) -> None:
        content = str(item.get("content") or "")[:20_000]
        item["content"] = content
        messages.append(item)
        collected_chars["value"] += len(content)
        while messages and collected_chars["value"] > transcript_limit:
            removed = messages.pop(0)
            collected_chars["value"] -= len(str(removed.get("content") or ""))
    # Summary 报告生成阶段由 run_summary_report 置为 False：Summary 自身的
    # 流式事件只转发给前端展示，不回流进 _runtime_messages（避免自我污染）。
    collect_state = {"enabled": True}

    def collector(event_type: str, **payload: Any) -> None:
        if collect_state["enabled"]:
            if event_type in ("text_delta", "thinking_delta"):
                key = f"{event_type.removesuffix('_delta')}:{payload.get('agent', '')}"
                delta = str(payload.get("delta") or payload.get("content") or "")
                size = buffer_sizes.get(key, 0)
                remaining = max(0, stream_limit - size)
                if remaining:
                    chunk = delta[:remaining]
                    buffers.setdefault(key, []).append(chunk)
                    buffer_sizes[key] = size + len(chunk)
            elif event_type in ("text_end", "thinking_end"):
                key = f"{event_type.removesuffix('_end')}:{payload.get('agent', '')}"
                full = "".join(buffers.pop(key, [])) or payload.get("full_text") or payload.get("content") or ""
                buffer_sizes.pop(key, None)
                # 推理链（thinking_end）仅供前端实时展示，不进入 Summary 报告素材：
                # 混入后模型会把 Agent 的内心独白当作会话正文复述进报告。正式回复
                # （text_end）与系统/工具事件仍正常收集。
                if event_type != "thinking_end" and full.strip():
                    append_message({
                        "event_type": "text_end",
                        "agent_name": str(payload.get("agent") or "system"),
                        "content": full,
                    })
            elif event_type in _SUMMARY_TRANSCRIPT_TYPES:
                agent_name = str(payload.get("agent") or "system")
                if event_type == "mission_start":
                    content = f"目标: {payload.get('target', '')} | 任务: {payload.get('goal', '')}"
                elif event_type == "mission_end":
                    content = f"状态: {payload.get('status', '未知')}"
                elif event_type == "phase_change":
                    content = str(payload.get("phase", ""))
                    agent_name = "system"
                elif event_type == "plan_updated":
                    content = json.dumps({
                        "items": payload.get("items", []),
                        "phase": payload.get("phase", ""),
                    }, ensure_ascii=False)
                elif event_type == "tool_call_end":
                    tool_name = str(payload.get("tool_name") or "").strip() or "unknown"
                    output = str(payload.get("output") or "").strip()
                    content = (
                        f"[工具调用: {tool_name}] {output}"
                        if output
                        else f"[工具调用: {tool_name}]（无输出）"
                    )
                elif event_type == "error":
                    content = str(payload.get("message", ""))
                else:
                    content = str(payload.get("content") or "")
                if content.strip():
                    append_message({
                        "event_type": event_type,
                        "agent_name": agent_name,
                        "content": content,
                    })
        if base_callback is not None:
            base_callback(event_type, **payload)

    # Summary 报告生成阶段暂停/恢复收集（供 run_summary_report 使用）。
    collector.suspend = lambda: collect_state.update(enabled=False)
    collector.resume = lambda: collect_state.update(enabled=True)

    return collector


def _summarize_tool_result(content: str) -> str:
    """把 tool_result 的 JSON 载荷压成一行摘要（工具名+返回码+长度+片段）。

    输入形如：
      {"agent": "...", "tool_name": "scoped_shell", "output": "<returncode>0..."}

    输出形如：
      [工具结果] scoped_shell rc=0 输出 1527 字符：PING 10.8.128.122 ...

    为什么必须摘要化（2026-12-15 实测）：tool_result 的 content 是完整
    工具输出（nmap 扫描、curl 响应、文件内容），单条 1.5~5KB。Summary
    模型看到里面有 HTML/命令回显，会把它们原样粘贴到报告章节里——
    实测会话 031e4822 的 PDF 出现「Welcome to Web_TR1」这种 HTTP
    响应原文。完整输出由证据链承载（模型按 evidence_id 引用，不抄原文）。
    """
    try:
        payload = json.loads(content)
    except (json.JSONDecodeError, TypeError):
        # 非 JSON（旧数据）：直接截断
        return f"[工具结果] {content[:300]}"
    if not isinstance(payload, dict):
        return f"[工具结果] {content[:300]}"
    tool = str(payload.get("tool_name") or payload.get("tool") or "?")
    output = str(payload.get("output") or "")
    # 从 XML 风格的 output 里抠 returncode（scoped_shell 的统一包装）
    rc_match = re.search(r"<returncode>(-?\d+)</returncode>", output)
    rc = rc_match.group(1) if rc_match else "?"
    # 去掉 XML 标签后的可读片段（前 300 字符）
    plain = re.sub(r"<[^>]+>", " ", output)
    plain = re.sub(r"\s+", " ", plain).strip()
    return (
        f"[工具结果] {tool} rc={rc} 输出 {len(output)} 字符：{plain[:300]}"
    )


def _summarize_tool_call(content: str) -> str:
    """tool_call_end → 一行「调用了什么工具」（不传完整参数）。

    输入：{"tool_call_id": "...", "tool_name": "scoped_shell",
           "full_args": "{\\"command\\": \\"nmap ...\\"}"}
    输出：[工具调用] scoped_shell
    """
    try:
        payload = json.loads(content)
    except (json.JSONDecodeError, TypeError):
        return f"[工具调用] {content[:120]}"
    if not isinstance(payload, dict):
        return f"[工具调用] {content[:120]}"
    tool = str(payload.get("tool_name") or payload.get("tool") or "?")
    return f"[工具调用] {tool}"


def _extract_text_block(content: str) -> str:
    """text_end → 正文（剥掉 block_id 等 JSON 包装）。

    输入：{"block_id": "text:Ethan:2", "full_text": "我先做端口探测。"}
    输出：我先做端口探测。
    """
    try:
        payload = json.loads(content)
    except (json.JSONDecodeError, TypeError):
        return content[:5000]
    if not isinstance(payload, dict):
        return content[:5000]
    text = str(payload.get("full_text") or payload.get("text") or "").strip()
    return text[:5000] if text else ""


def _build_summary_transcript(messages: list[dict], maximum_chars: int = 120_000) -> str:
    """从收集的会话事件构建去重、按时间排序且有长度上限的总结输入。

    对原始材料做确定性摘要化（不依赖提示词约束，见
    ``_summary_mission_context`` 的说明）：
      - ``tool_result`` → 工具名 + rc + 输出长度 + 300 字符片段；
      - ``tool_call_end`` → 只留工具名（完整命令剥离）；
      - ``text_end`` → 只留正文（剥掉 block_id 等 JSON 包装）；
      - 纯控制事件（agent_reply_started/thinking_start/...）→ 跳过。
    """
    lines: list[str] = []
    last_signature: tuple[str, str] | None = None
    for item in messages:
        event_type = str(item.get("event_type") or "message")
        content = str(item.get("content") or "").strip()
        if not content:
            continue
        # 兜底：推理链记录（旧数据或异常混入）绝不出现在报告素材中。
        if event_type in ("thinking_end", "thinking_delta"):
            continue
        # 工具结果摘要化：不传原文（原文含 HTML/命令回显，模型会照抄）
        if event_type == "tool_result":
            content = _summarize_tool_result(content)
        # 工具调用参数：只留工具名（完整命令由 tool_result 摘要承载）
        elif event_type == "tool_call_end":
            content = _summarize_tool_call(content)
        # 文本块：只留正文（去掉 block_id 等 JSON 包装）
        elif event_type == "text_end":
            content = _extract_text_block(content)
        # 纯控制事件：对报告无信息量
        elif event_type in ("agent_reply_started", "thinking_start", "text_start",
                            "tool_call_start", "target_info"):
            continue
        agent = str(item.get("agent_name") or "system")
        signature = (agent, content)
        if signature == last_signature:
            continue
        last_signature = signature
        # 非工具结果：截断到 5000 字符（报告正文/专家结论通常够用）
        lines.append(f"#{len(lines) + 1} [{event_type}] [{agent}] {content[:5000]}")

    selected: list[str] = []
    used = 0
    for line in reversed(lines):
        if selected and used + len(line) > maximum_chars:
            break
        selected.append(line)
        used += len(line)
    selected.reverse()
    omitted = len(lines) - len(selected)
    prefix = f"[说明] 因长度限制省略最早的 {omitted} 条低优先级记录。\n" if omitted else ""
    return prefix + "\n".join(selected)


def _summary_mission_context(mission: MissionState) -> dict[str, Any]:
    """返回报告专用状态；移除已在 transcript 中提供的原始事件流与原始材料。

    ## 为什么必须做确定性裁剪（2026-12-15 实测，会话 031e4822 复盘）

    PDF 报告第 21 页出现**第二个「四、测试结果」**，内容正是旧报告的
    第四章（Recon 报告原文），还夹着 `Welcome to Web_TR1` 这种 HTTP
    响应原文。逐项定位到四个来源：

      1. ``mission.summary`` = 上一次生成的报告全文（43,927 字符）——
         模型看到里面已有完整报告，就原样保留 + 追加新内容；
      2. ``evidence_records[].summary`` = 专家报告全文（43KB）——
         模型整段复制《侦察报告》《Hunt 报告》；
      3. ``action_history`` = 工具调用明细（396KB）——含完整命令与
         输出原文（`Welcome to Web_TR1` 就在这里）；
      4. ``failed_paths`` = 失败尝试（96KB）——同样含命令与输出原文。

    ## 为什么不用提示词约束

    实测：只剔除 summary + 在 SUMMARY.md 里加「禁止粘贴原始材料」硬性
    约束 → 报告仍有 **12 个一级章节**（重复依旧）。小模型（deepseek-flash）
    对软约束遵守度低，而确定性裁剪是代码层面的，换任何模型都稳定。

    ## 裁剪策略

    - 报告正文（summary）：**完全剔除**——报告是输出不是输入；
    - 证据正文：只留元数据 + 200 字符预览（正文由 transcript 的
      ``text_end`` 承载，专家报告实测 3318~4000 字符 < 5000 截断阈值，
      不丢信息）；
    - 工具明细/失败尝试：只留可审计摘要（工具名/状态/失败类型），
      命令与输出原文由 transcript 承载。
    """
    data = mission.to_dict()
    data.pop("events", None)
    # 1. 报告正文：输出不是输入
    data.pop("summary", None)
    # 2. 证据正文：只留可引用的元数据
    evidence = data.get("evidence_records")
    if isinstance(evidence, list):
        data["evidence_records"] = [
            {
                "id": item.get("id"),
                "source": item.get("source"),
                "kind": item.get("kind"),
                "category": item.get("category"),
                "confidence": item.get("confidence"),
                "fingerprint": item.get("fingerprint"),
                "created_at": item.get("created_at"),
                # 正文只留前 200 字符做定位提示，不提供全文
                "summary_preview": str(item.get("summary") or "")[:200],
            }
            for item in evidence
            if isinstance(item, dict)
        ]
    # 3. 工具调用明细：只留最近 20 条的可审计摘要
    #    （单条原始记录 ~4KB：parameters 544 + command 505 + result_summary 1269）
    history = data.get("action_history")
    if isinstance(history, list) and history:
        data["action_history_total"] = len(history)
        data["action_history"] = [
            {
                "tool": item.get("tool") or item.get("action_type"),
                "target": item.get("target"),
                "status": item.get("status"),
                "result_valid": item.get("result_valid"),
                "decision": item.get("decision"),
                "created_at": item.get("created_at"),
            }
            for item in history[-20:]
            if isinstance(item, dict)
        ]
    # 4. 失败尝试：只留最近 10 条的摘要
    failed = data.get("failed_paths")
    if isinstance(failed, list) and failed:
        data["failed_paths_total"] = len(failed)
        data["failed_paths"] = [
            {
                "tool": item.get("tool"),
                "failure_type": item.get("failure_type"),
                "failure_reason": item.get("failure_reason"),
                "resolution": item.get("resolution"),
                "retry_count": item.get("retry_count"),
                "created_at": item.get("created_at"),
            }
            for item in failed[-10:]
            if isinstance(item, dict)
        ]
    return data


# Summary 输入预算（2026-11-15 详细度回归复盘）：
# - 云端模型 prefill 快、无超时压力：按中文实测 ~1.5 字符/token 折算、
#   预留 35%（报告正文+系统提示），128k 上下文即可恢复 ef3a4ae 时代的
#   120k 字符输入水平；
# - 本地 llama.cpp/vLLM 的 prefill 耗时超线性，仍按保守 1.2 字符/token
#   折算并预留 45%，同时超时上限上浮 60%（见 run_summary_report）。
_SUMMARY_LOCAL_CHARS_PER_TOKEN = 1.2
_SUMMARY_LOCAL_RESERVE_RATIO = 0.45
_SUMMARY_CLOUD_CHARS_PER_TOKEN = 1.5
_SUMMARY_CLOUD_RESERVE_RATIO = 0.35
_SUMMARY_LOCAL_TIMEOUT_SCALE = 1.6
_SUMMARY_MIN_TRANSCRIPT_CHARS = 6_000
_SUMMARY_MAX_TRANSCRIPT_CHARS = 120_000
# 报告生成超时：本地小模型长文输出可能极慢，超时即走结构化兜底
# （绝不无限期挂住收尾阶段，导致前端长时间看不到报告）。
_SUMMARY_TIMEOUT_SECONDS = float(os.environ.get("LINGSHU_SUMMARY_TIMEOUT", "300"))


def _knowledge_caps(tier_scale: float) -> dict[str, int]:
    """按端点分档返回 Knowledge Context 检索参数（2026-11-15 一刀切排查）。

    默认值与 Tools/KnowledgeBase.py 的 _DEFAULT_* 一致（本地档）；
    云端放大 fetch/context_k/单条/总量（fetch 受检索层 min(k,10) 约束）。
    """
    scale = max(1.0, tier_scale)
    return {
        "fetch_k": min(10, int(8 * scale)),
        "context_k": int(4 * scale),
        "max_item_chars": int(800 * scale),
        "max_context_chars": int(3600 * scale),
    }


def _summary_provider_is_local(provider: str, model_name: str | None) -> bool:
    """判断 Summary 用的供应商端点是否本地/私网（决定预算与篇幅分档）。

    探测实现统一在 core.model_registry.provider_endpoint_is_local
    （agent.context.context_tier_scale 与各处分档共用同一规则）。
    """
    try:
        from core.model_registry import provider_endpoint_is_local

        return provider_endpoint_is_local(provider, model_name)
    except Exception:  # noqa: BLE001 — 探测失败按保守（本地）分档
        return True


def _summary_input_budget(
    provider: str, model_name: str | None, *, is_local: bool | None = None,
) -> int:
    """按目标模型的 context_size 折算 Summary 输入的字符预算（本地/云端分档）。

    取不到配置时回退 128k token 的保守值。最小值兜底保证短任务仍可总结。
    """
    context_tokens = 128_000
    if is_local is None:
        is_local = _summary_provider_is_local(provider, model_name)
    try:
        from core.model_registry import list_llm_providers
        wanted = (model_name or "").strip()
        for entry in list_llm_providers(owner_is_superadmin=True):
            if str(entry.get("provider") or "") != str(provider or ""):
                continue
            models = entry.get("models") or []
            chosen = None
            for model in models:
                if wanted and str(model.get("name") or "") == wanted:
                    chosen = model
                    break
            if chosen is None and models:
                chosen = models[0]
            settings = (chosen or {}).get("settings") or {}
            size = int(settings.get("context_size") or 0)
            if size > 0:
                context_tokens = size
                break
    except Exception:  # noqa: BLE001 — 预算探测失败回退保守值
        pass
    if is_local:
        chars_per_token, reserve = (
            _SUMMARY_LOCAL_CHARS_PER_TOKEN, _SUMMARY_LOCAL_RESERVE_RATIO,
        )
    else:
        chars_per_token, reserve = (
            _SUMMARY_CLOUD_CHARS_PER_TOKEN, _SUMMARY_CLOUD_RESERVE_RATIO,
        )
    usable_tokens = int(context_tokens * (1 - reserve))
    return max(
        _SUMMARY_MIN_TRANSCRIPT_CHARS,
        min(int(usable_tokens * chars_per_token), _SUMMARY_MAX_TRANSCRIPT_CHARS),
    )


def _summary_length_directive(is_local: bool) -> str:
    """按模型分档返回追加到 Summary 任务指令末尾的篇幅要求。

    SUMMARY.md 的固定篇幅段为本地小模型的防超时保守值；云端模型 prefill
    快，在任务指令中放宽到 5000~8000 字以恢复详细度（任务指令优先级
    高于系统提示的固定篇幅段）。
    """
    if is_local:
        return (
            "【篇幅要求】本轮使用本地模型：请遵守系统提示中的篇幅控制"
            "（正文 ≤2500 字），优先保证五章节完整与关键结论。"
        )
    return (
        "【篇幅要求】本轮使用云端模型，输出能力充足：报告正文目标 "
        "5000~8000 字（系统提示中的 2500 字篇幅控制不适用本轮）。"
        "五个章节齐全的前提下尽量详实：'三、测试综述'展开攻击链推理"
        "过程与关键判断依据；'四、测试结果'逐条列出漏洞发现（现象、"
        "复现命令要点、影响面）；已验证发现附完整复现要点；表格与"
        "流程图（```mermaid```）在有助于理解时积极使用。"
    )


def _summary_inputs_within_budget(
    mission: MissionState,
    messages: list[dict],
    *,
    provider: str,
    model_name: str | None,
    user_id: int | None,
    is_local: bool | None = None,
) -> tuple[str, dict[str, Any]]:
    """按模型上下文预算裁剪 Summary 输入，返回 (transcript, mission_data)。

    结构化状态与会话记录共享同一预算：状态优先（保证判据/证据完整），
    剩余额度给会话记录（从最新往回取，见 _build_summary_transcript）。
    """
    budget = _summary_input_budget(provider, model_name, is_local=is_local)
    mission_data = _summary_mission_context(mission)
    state_text = json.dumps(mission_data, ensure_ascii=False, indent=2)
    # 状态最多占预算的 45%，避免大任务把会话记录挤成零
    state_limit = max(4_000, int(budget * 0.45))
    if len(state_text) > state_limit:
        # 超限时裁剪高体积明细（证据全文/事实列表），保留判据关键字段
        trimmed = dict(mission_data)
        for key in ("evidence_records", "facts", "findings", "attack_chain",
                    "failed_paths", "action_history"):
            values = trimmed.get(key)
            if isinstance(values, list) and len(values) > 40:
                trimmed[key] = values[-40:]
        state_text = json.dumps(trimmed, ensure_ascii=False, indent=2)[:state_limit]
        mission_data = trimmed
    transcript_budget = max(_SUMMARY_MIN_TRANSCRIPT_CHARS, budget - len(state_text))
    transcript = _build_summary_transcript(messages, maximum_chars=transcript_budget)
    return transcript, mission_data


async def run_summary_report(
    mission: MissionState,
    *,
    provider: str,
    model_ver: str,
    model_name: str | None = None,
    messages: list[dict],
    event_callback: Callable[[str, dict[str, Any]], None] | None,
    reports_dir: Path,
    report_key: str,
    offloader: Any = None,
    agent_tasks: set[asyncio.Task[Any]] | None = None,
    store: MissionStore | None = None,
    user_id: int | None = None,
) -> str:
    """调用 Summary Agent，总结完整会话并原子生成 PDF 报告（run_mission 收尾阶段）。

    Args:
        mission: 已进入终态的任务状态（报告写入 mission.summary 并持久化）
        provider/model_ver: 模型提供商标识与思考级别
        messages: 会话事件列表（由 _make_summary_collector 收集）
        event_callback: 事件回调（expert_joined / Summary 流式正文 / report_ready）
        reports_dir: PDF 输出目录
        report_key: PDF 文件名标识（session_id；CLI 模式无 session_id 时用 mission_id）
        offloader: Summary Agent 的上下文卸载器（复用会话 Workspace）
        agent_tasks: 当前会话活跃的 Agent reply task 注册表
        store: 任务状态持久化（可选；提供时保存更新后的 mission）
        user_id: Web 用户 id；提供时按用户模型池加载配置，并优先使用
            用户为 summary 角色设置的模型分工绑定

    Returns:
        生成的报告正文 Markdown
    """
    runtime = RuntimeConfig.from_env(user_id=user_id)
    # 报告使用与主任务相同的模型；思考强度沿用级别映射（旧 Ver 语义），
    # model_ver 为具体模型名（API 路径）时取 medium。
    summary_intensity = {"Low": "off", "Min": "medium", "Max": "high"}.get(
        str(model_ver or ""), "medium",
    )
    summary_provider, summary_model_name = provider, model_name
    if user_id is not None:
        binding = get_agent_model_bindings(user_id).get("summary")
        if binding and binding.get("provider") and binding.get("model"):
            summary_provider = str(binding["provider"])
            summary_model_name = str(binding["model"])
            if binding.get("thinking_intensity"):
                summary_intensity = str(binding["thinking_intensity"])
    # 本地/云端分档：输入预算、篇幅要求与超时都随端点能力缩放
    # （2026-11-15 详细度回归复盘：一刀切 1.0 字符/token + 2500 字上限
    # 让云端报告的输入/输出双双砍半）。
    summary_is_local = _summary_provider_is_local(summary_provider, summary_model_name)
    # 输入预算按模型上下文自适应：本地小上下文模型（如 llama.cpp 32k）在
    # 5 万+12 万字符的固定上限下会直接超时或截断（思考模式更甚），导致
    # "Summary Agent 未返回报告正文"降级。这里按 context_size 折算字符预算。
    transcript, mission_data = _summary_inputs_within_budget(
        mission, messages, provider=summary_provider, model_name=summary_model_name,
        user_id=user_id, is_local=summary_is_local,
    )
    prompt = (
        "请总结以下一次完整授权安全测试。\n\n"
        f"【结构化任务状态】\n{json.dumps(mission_data, ensure_ascii=False, indent=2)}\n\n"
        f"【完整会话记录】\n{transcript}\n\n"
        "【写作约束】会话记录中的条目是实际发生的对话、动作与工具结果。"
        "报告必须基于这些事实撰写，不得复述、引用或编造任何 Agent 的"
        "内心独白、计划性思考或推理过程；未发生的步骤不得写入报告。"
        f"\n\n{_summary_length_directive(summary_is_local)}"
    )
    if event_callback is not None:
        event_callback(
            "expert_joined",
            expert_name=SUMMARY_EXPERT,
            specialty="对话总结与 PDF 报告",
            agent=SUMMARY_EXPERT,
        )
    try:
        # 报告生成是"结构化转写"任务，不需要长链推理：关闭思考可避免本地
        # 模型把预算耗在 reasoning_content 上（实测 Qwen3 长输入下思考会吃满
        # max_tokens 导致正文为空/超时），并显著缩短出报告时间。
        model = create_model(
            provider=summary_provider,
            model=summary_model_name,
            thinking_intensity="off",
            temperature=0.2,
            web_search=False,
            config=runtime,
        )
        set_usage_context(model, user_id, report_key, "summary")
        summary_agent = create_summary_agent(
            model,
            mission_mode=str(mission.mission_mode or ""),
            offloader=offloader,
            # 报告完整性优先，不使用运行阶段为低延迟设置的角色级裁剪。
            context_config=build_agent_context_config(),
        )
        token = bind_agent_tasks(agent_tasks if agent_tasks is not None else set())
        # Summary 自身的流式事件只转发给前端展示，不回流进 _runtime_messages
        # （否则下一次报告生成会把本次总结过程当成任务会话内容）。
        _suspended = hasattr(event_callback, "suspend")
        if _suspended:
            event_callback.suspend()
        try:
            # 本地端点 prefill 超线性：更长的详细输入配套更高的超时上限
            # （云端维持默认值；环境变量显式配置时以配置为准不再缩放）。
            summary_timeout = _SUMMARY_TIMEOUT_SECONDS
            if summary_is_local and "LINGSHU_SUMMARY_TIMEOUT" not in os.environ:
                summary_timeout = round(_SUMMARY_TIMEOUT_SECONDS * _SUMMARY_LOCAL_TIMEOUT_SCALE)
            result = await asyncio.wait_for(
                stream_agent_reply(
                    summary_agent,
                    UserMsg(name="Orchestrator", content=prompt),
                    prefix="[Summary] ",
                    on_event=event_callback,
                ),
                timeout=summary_timeout,
            )
        finally:
            if _suspended and hasattr(event_callback, "resume"):
                event_callback.resume()
            reset_agent_tasks(token)
        summary = (result.get_text_content() or "").strip()
        if not summary:
            raise RuntimeError("Summary Agent 未返回报告正文")
    except asyncio.CancelledError:
        raise
    except Exception as summary_exc:
        # 模型服务暂时不可用时仍必须为每次正常结束的任务留下可下载报告。
        logger.exception("Summary Agent 调用失败: %s", summary_exc)
        summary = mission.summary.strip() if mission.summary else (
            "# 执行摘要\n\n"
            f"授权目标：{mission.target}\n\n"
            f"任务目标：{mission.goal}\n\n"
            f"最终阶段：{mission.phase.value}\n\n"
            f"安全发现：{len(mission.findings)} 条；攻击链步骤：{len(mission.attack_chain)} 条。\n\n"
            "# 总结状态\n\nSummary Agent 调用失败，本文由结构化任务状态自动生成；"
            "完整对话仍保存在会话审计记录中。"
        )
        if event_callback is not None:
            event_callback(
                "message",
                agent=SUMMARY_EXPERT,
                content=f"{summary}\n\n> 自动降级原因：{summary_exc}",
            )

    summary, repaired_sections = prepare_mission_report_markdown(
        summary,
        mission.to_dict(),
    )
    # 验证闭环是确定性事实：追加系统生成的统计与逐条状态，避免 Summary
    # 模型把未验证发现写成成功漏洞。
    verification_section = verification_report_section(mission)
    if verification_section:
        summary = summary.rstrip() + "\n\n" + verification_section
    mission.summary = summary
    mission.record(
        "Summary",
        "conversation_summarized",
        message_count=len(messages),
        repaired_sections=repaired_sections,
    )
    if store is not None:
        store.save(mission)
        mission_data = mission.to_dict()
        # 报告属于 Workspace 管理的数据写入；磁盘到达安全水位后不得继续
        # 生成大文件，Mission JSON 终态仍已在上方原子保存。
        await asyncio.to_thread(get_workspace_service().ensure_capacity)
        report_path = await asyncio.to_thread(
            generate_mission_pdf,
            report_key,
            summary,
            mission_data,
            reports_dir,
        )
    if event_callback is not None:
        event_callback(
            "report_ready",
            agent="system",
            filename=report_path.name,
            url=f"/api/session/{report_key}/report",
            message="对话总结与 PDF 报告已生成",
        )
    print(f"[系统] 任务报告已生成: {report_path}")
    return summary


async def _finalize_summary_report(
    mission: MissionState,
    *,
    provider: str,
    model_ver: str,
    model_name: str | None = None,
    messages: list[dict],
    event_callback: Callable[[str, dict[str, Any]], None] | None,
    reports_dir: Path,
    report_key: str,
    offloader: Any = None,
    agent_tasks: set[asyncio.Task[Any]] | None = None,
    store: MissionStore | None = None,
    user_id: int | None = None,
    fast_summary: bool = True,
) -> None:
    """兜底 Summary 收尾：无论任务成败都尽力生成报告，且不改变任务终态。

    正常完成、模型护栏安全收尾、未预期异常三条路径统一走这里——
    “无论如何最后都先出 summary 报告，之后才能报失败”。
    报告阶段失败/中断只记录日志或事件，绝不覆盖主任务结论。

    Args:
        同 run_summary_report；messages 为空时直接跳过。
    """
    if not messages:
        return
    if not fast_summary:
        # fast 模式关闭总结：不调 Summary LLM、不渲染 PDF、不发 report_ready；
        # 用结构化兜底文案填充 mission.summary，保证报告端点与重放可读。
        if not (mission.summary or "").strip():
            mission.summary = (
                f"# 任务速览（fast 模式总结已关闭）\n\n"
                f"- 结果：{'成功' if mission.success else '失败'}\n"
                f"- Flag：{mission.flag or '未获取'}\n"
                f"- 攻击链步骤：{len(mission.attack_chain)}；"
                f"证据：{len(mission.evidence_records)}；事实：{len(mission.facts)}\n"
                f"- 失败路径：{len(mission.failed_paths)}\n\n"
                "详细过程请查看会话事件流与审计链（.TaskMemory/sessions/）。"
            )
        mission.record("system", "fast_summary_skipped")
        if store is not None:
            store.save(mission)
        return
    try:
        await run_summary_report(
            mission,
            provider=provider,
            model_ver=model_ver,
            model_name=model_name,
            messages=messages,
            event_callback=event_callback,
            reports_dir=reports_dir,
            report_key=report_key,
            offloader=offloader,
            agent_tasks=agent_tasks,
            store=store,
            user_id=user_id,
        )
    except asyncio.CancelledError:
        # 任务已固化终态时，报告阶段的取消不得覆盖任务结论。
        if mission.phase in (Phase.COMPLETED, Phase.FAILED):
            print("[系统] Summary 报告阶段被中断，已保留任务终态。")
            if event_callback is not None:
                event_callback(
                    "report_error",
                    message="Summary Agent 在任务完成后被中断，已保留任务终态和结构化摘要",
                    agent="system",
                )
        else:
            raise
    except Exception as summary_exc:
        logger.exception("Summary Agent 调用失败: %s", summary_exc)
        if event_callback is not None:
            event_callback(
                "report_error",
                message="总结或 PDF 报告生成失败，详情见服务端日志",
                agent="system",
            )


class _ApprovalBroker:
    """人工审批协调器：首次进入攻击阶段前等待操作员批准。

    双通道：
    - CLI 模式（无 input_queue）：在终端阻塞式询问 y/n；
    - API 模式：通过 event_callback 推送 approval_required 事件，
      并挂起等待 _poll_input_queue 经由 feed() 送入的用户答复。
    """

    def __init__(
        self,
        event_callback: Callable[[str, dict[str, Any]], None] | None,
        input_queue: asyncio.Queue | None,
    ) -> None:
        self._event_callback = event_callback
        self._input_queue = input_queue
        self._pending: asyncio.Future[dict[str, Any]] | None = None
        self._current_options: list[dict[str, Any]] = []
        self._current_approval_type = "exploitation"
        self._recent_inputs: list[str] = []  # 近 5 条未被审批消费的消息，用于审批挂起时回看

    @property
    def waiting(self) -> bool:
        """当前是否有挂起等待答复的审批请求。"""
        return self._pending is not None and not self._pending.done()

    def stash_input(self, user_input: str) -> None:
        """缓存未被审批消费的用户消息（最多 5 条）。审批挂起时可用于回看。"""
        self._recent_inputs.append(user_input)
        if len(self._recent_inputs) > 5:
            self._recent_inputs.pop(0)

    async def request(self, reason: str, scan_summary: dict | None = None) -> dict[str, Any]:
        """发起一次攻击阶段审批请求，返回是否批准。

        Args:
            reason: LLM 写的攻击理由
            scan_summary: 可选的结构化扫描摘要（目标/侦察发现/作战计划等）
        """
        if self._input_queue is None:
            return await self._ask_cli(reason, scan_summary)
        return await self._ask_api(reason, scan_summary)

    async def _ask_cli(self, reason: str, scan_summary: dict | None = None) -> dict[str, Any]:
        """CLI 通道：终端询问操作员（executor 中运行避免阻塞事件循环）。"""
        print(f"\n{'='*60}")
        approval_type = str((scan_summary or {}).get("approval_type") or "exploitation")
        if approval_type == "scope":
            print("[人工审批] Orchestrator 请求确认授权范围")
        elif approval_type == "containment":
            print("[人工审批] Orchestrator 请求授权执行处置动作（会修改目标/本机状态）")
        else:
            print("[人工审批] Orchestrator 请求进入攻击阶段（EXPLOITATION）")
        if scan_summary:
            target = scan_summary.get("target", "未知")
            print(f"[目标] {target}")
            containment_plan = scan_summary.get("containment_plan")
            if isinstance(containment_plan, dict):
                print(
                    f"[处置方案] {containment_plan.get('kind')} → "
                    f"{containment_plan.get('target')}",
                )
                print(f"[执行位置] {'目标主机（SSH）' if containment_plan.get('remote') else '本机'}")
                print(f"[命令] {containment_plan.get('command')}")
                print(f"[回滚] {containment_plan.get('rollback') or '（不可逆）'}")
                print(f"[复测] {containment_plan.get('verify_command') or '（未定义）'}")
                if scan_summary.get("requires_remote_auth"):
                    print(
                        "[注意] 目标为远程主机但未配置 SSH 凭据：CLI 无法现场补充，"
                        "请在创建任务时填写「目标 SSH 凭据」，本次将无法执行。",
                    )
            findings = scan_summary.get("findings", [])
            if findings:
                print(f"[侦察发现] ({len(findings)} 条)")
                for f in findings[-3:]:  # 最近 3 条
                    print(f"  • [{f.get('source','?')}] {f.get('report','')[:200]}")
            plan_items = scan_summary.get("plan_items", [])
            if plan_items:
                print(f"[作战计划] ({len(plan_items)} 条)")
                for item in plan_items:
                    emoji = {"completed": "✅", "in_progress": "🔄", "pending": "⏳"}.get(item.get("status"), "⏳")
                    print(f"  {emoji} [{item.get('phase','?')}] {item.get('content','')}")
            options = scan_summary.get("approval_options", [])
            if options:
                print(f"[候选攻击方案] ({len(options)} 个)")
                for index, option in enumerate(options, 1):
                    print(f"  {index}. {option.get('title')} [风险 {option.get('risk')}] — {option.get('summary')}")
        print(f"[攻击理由] {reason}")
        print(f"{'='*60}")
        loop = asyncio.get_running_loop()
        try:
            answer = await loop.run_in_executor(
                None, input, "[人工审批] 是否批准？(y/n): ",
            )
        except (EOFError, KeyboardInterrupt):
            print("\n[人工审批] 输入中断，视为拒绝。")
            return {"approved": False, "decision": "拒绝", "selected_plan_id": "", "priority_order": []}
        approved = answer.strip().lower() in _APPROVAL_YES
        options = (scan_summary or {}).get("approval_options", [])
        selected = options[0].get("id", "") if options else ""
        priority_order = [str(option.get("id", "")) for option in options if option.get("id")]
        if approved and options:
            try:
                selection = await loop.run_in_executor(
                    None, input, f"[人工审批] 选择方案 (1-{len(options)}，默认 1): ",
                )
                if selection.strip().isdigit() and 1 <= int(selection) <= len(options):
                    selected = str(options[int(selection) - 1].get("id", selected))
            except (EOFError, KeyboardInterrupt):
                pass
        action_label = {
            "scope": "授权范围调整",
            "containment": "处置执行",
        }.get(approval_type, "攻击阶段授权")
        print(f"[人工审批] 操作员{'批准' if approved else '拒绝'}了{action_label}。")
        return {
            "approved": approved,
            "decision": "批准" if approved else "拒绝",
            "selected_plan_id": selected,
            "priority_order": priority_order,
        }

    async def _ask_api(self, reason: str, scan_summary: dict | None = None) -> dict[str, Any]:
        """API 通道：推送 approval_required 事件，挂起等待用户答复。"""
        if self.waiting:
            return {"approved": False, "decision": "拒绝", "selected_plan_id": "", "priority_order": []}
        # 推送审批事件到 SSE
        payload: dict[str, Any] = {"reason": reason, "agent": "Orchestrator"}
        if scan_summary:
            payload["scan_summary"] = scan_summary
        self._current_options = list((scan_summary or {}).get("approval_options", []))
        self._current_approval_type = str((scan_summary or {}).get("approval_type") or "exploitation")
        if self._event_callback is not None:
            self._event_callback("approval_required", **payload)
        loop = asyncio.get_running_loop()
        self._pending = loop.create_future()
        # 回看近期缓存：若用户在审批请求到达前已发送了答复，直接消费
        for recent in self._recent_inputs:
            if self.feed(recent):
                self._recent_inputs.clear()
                return await self._pending
        self._recent_inputs.clear()
        try:
            return await self._pending
        finally:
            self._pending = None
            self._current_options = []
            self._current_approval_type = "exploitation"

    def feed(self, user_input: str) -> bool:
        """处理 input_queue 收到的用户消息；返回 True 表示已被审批消费。
        支持三态决策：批准 / 补充侦察（视为拒绝但语义保留）/ 拒绝。
        """
        if not self.waiting:
            return False
        raw = user_input.strip()
        parsed: dict[str, Any] = {}
        if raw.startswith("{"):
            try:
                value = json.loads(raw)
                if isinstance(value, dict):
                    parsed = value
            except json.JSONDecodeError:
                pass
        decision = str(parsed.get("decision") or raw).strip()
        lower = decision.lower()
        approved = lower in _APPROVAL_YES
        allowed_ids = [str(option.get("id")) for option in self._current_options if option.get("id")]
        selected_plan_id = str(parsed.get("selected_plan_id") or (allowed_ids[0] if allowed_ids else ""))
        if allowed_ids and selected_plan_id not in allowed_ids:
            selected_plan_id = allowed_ids[0]
        priority_order = [
            str(value) for value in parsed.get("priority_order", [])
            if str(value) in allowed_ids
        ]
        for option_id in allowed_ids:
            if option_id not in priority_order:
                priority_order.append(option_id)
        result = {
            "approved": approved,
            "decision": decision,
            "selected_plan_id": selected_plan_id,
            "priority_order": priority_order,
        }
        # 处置审批可携带操作员现场补充的 SSH 凭据（host 由 Orchestrator 锚定任务目标）
        if isinstance(parsed.get("target_auth"), dict):
            result["target_auth"] = parsed["target_auth"]
        if self._event_callback is not None:
            self._event_callback(
                "approval_resolved",
                approved=approved,
                decision=decision,
                selected_plan_id=selected_plan_id,
                priority_order=priority_order,
                approval_type=self._current_approval_type,
                agent="Orchestrator",
            )
        self._pending.set_result(result)
        return True


def _prepare_workspace(target_spec: TargetSpec) -> tuple[str, Path, dict | None]:
    """为文件/归档目标准备工作目录。

    根据目标类型（network / archive / single_file / directory）分别处理：
    - network:        直接返回 "host:port" 字符串与全局 WorkDir，无清单；
    - archive:        安全解压到独立子目录，并返回文件清单（数量/大小/文件列表）；
    - single_file:    工作目录为文件所在目录，目标字符串即文件绝对路径；
    - directory:      工作目录即目录本身。

    Returns:
        (target_string, workspace_path, manifest_dict|None)
        - target_string: 传给 Agent 的规范化目标描述
        - workspace_path: Agent 可用的工作目录（写入扫描产物等）
        - manifest_dict:  归档解压清单；非归档目标为 None
    """
    # ── 网络目标：无需解压，直接拼接 host:port ──
    if target_spec.kind == "network":
        host = target_spec.host or target_spec.original_input  # 兜底使用原始输入
        if target_spec.port is not None:
            return f"{host}:{target_spec.port}", _WORKDIR_ROOT, None
        return host, _WORKDIR_ROOT, None

    # ── 归档目标（.zip/.tar.gz/.pcapng 等）：安全解压到独立工作目录 ──
    if target_spec.kind == "archive" and target_spec.original_path is not None:
        # 以「文件名 + 内容 hash 前 12 位」命名工作目录，避免不同任务相互污染
        sha256 = target_spec.sha256 or "unknown"
        workdir = _WORKDIR_ROOT / f"{target_spec.original_path.stem}_{sha256[:12]}"
        print(f"[系统] 安全解压: {target_spec.original_path.name} → {workdir}")
        try:
            # safe_extract 内部校验校验和、拦截路径穿越/软链攻击等
            manifest = safe_extract(target_spec.original_path, workdir, sha256)
            # 转成普通 dict，便于后续传给 classify() 与持久化
            manifest_dict = {
                "file_count": manifest.file_count,
                "total_bytes": manifest.total_bytes,
                "files": manifest.files,
                "encrypted": manifest.encrypted,
                "warning": manifest.warning,
            }
            if manifest.encrypted:
                print(f"[系统] 加密归档未自动解压: {manifest.warning}；保留原文件继续分析口令")
                return str(target_spec.original_path), target_spec.original_path.parent, manifest_dict
            print(
                f"[系统] 解压完成: {manifest.file_count} 个文件, "
                f"{manifest.total_bytes:,} 字节"
            )
            return str(workdir), workdir, manifest_dict
        except SafeExtractError as exc:
            # 安全校验失败终止当前任务。用 RuntimeError 而非 SystemExit：
            # SystemExit 是 BaseException，在 Web 后端（api.py 的会话任务）
            # 里会穿透 except Exception 并杀死整个 uvicorn 进程（2026-11-15
            # 压测复盘：畸形 7z 归档触发全服崩溃）；CLI main() 会把它包装
            # 成非零退出，行为不变。
            raise RuntimeError(f"[安全错误] 解压失败: {exc}") from exc

    # ── 单个文件目标：直接使用文件所在目录，目标即文件路径 ──
    if target_spec.kind == "single_file" and target_spec.original_path is not None:
        workdir = target_spec.original_path.parent
        return str(target_spec.original_path), workdir, None

    # ── 目录目标：目录本身就是工作区 ──
    if target_spec.kind == "directory" and target_spec.workspace is not None:
        return str(target_spec.workspace), target_spec.workspace, None

    # 理论上 normalize_target 已保证不会走到这里，兜底防御
    # （RuntimeError：Web 会话任务里可被 except Exception 捕获标记任务失败，
    # 不会像 SystemExit 那样杀死整个后端进程）
    raise RuntimeError(f"无法处理目标类型: {target_spec.kind}")


def _extract_declared_network_targets(text: str) -> list[str]:
    """提取用户明确写在任务说明中的网络目标。

    文件型任务常会把“目标服务器 IP / 域名 / SSH 端口”写在任务书中。
    这些信息与 API 中直接填写目标同属用户的初始授权输入，不能再被误判为
    Agent 运行时发现的范围扩容。为避免把一般文本中的域名误纳入范围，裸 IP
    与裸域名仅从带有目标语义的行（及其后两行）提取；完整 URL 和 host:port
    则被视为明确目标表达。
    """
    # Agent 报告常用 Markdown 粗体/代码标记包裹字段（如 **目标服务器**：`10.0.0.1`），
    # 先去除展示标记，避免确定性目标提取漏掉已明确写出的地址。
    text = re.sub(r"[`*_]", "", text)
    candidates: dict[str, int | None] = {}

    def add(value: str) -> None:
        value = value.rstrip(".,;，；:：")
        if not value:
            return
        try:
            spec = normalize_target(value)
        except ValueError:
            return
        if spec.kind == "network" and spec.host:
            # 同一个 URL 会同时命中 URL 与 hostname；显式端口优先，
            # 避免把 example.com 与 example.com:443 记成两个授权目标。
            if spec.port is not None or spec.host not in candidates:
                candidates[spec.host] = spec.port

    # URL、host:port 本身已经表达了连接目标，不依赖额外中文标签。
    for value in _DECLARED_URL.findall(text):
        add(value)
    for value in _DECLARED_HOST_PORT.findall(text):
        add(value)

    labelled_lines_remaining = 0
    for line in text.splitlines():
        is_labelled = bool(_DECLARED_TARGET_LABEL.search(line))
        if is_labelled:
            labelled_lines_remaining = 2
        if is_labelled or labelled_lines_remaining:
            for value in _DECLARED_IPV4.findall(line):
                add(value)
            for value in _DECLARED_HOSTNAME.findall(line):
                add(value)
        if labelled_lines_remaining:
            labelled_lines_remaining -= 1
    return sorted(
        f"{host}:{port}" if port is not None else host
        for host, port in candidates.items()
    )


def _read_taskbook_text(path: Path | str) -> str:
    """读取常见任务书格式的可检索文本；失败时安全返回空串。

    仅读取文档结构，不执行文档中的宏、脚本或压缩包内容。
    """
    path = Path(path)
    suffix = path.suffix.lower()
    try:
        if suffix in {".md", ".markdown", ".txt", ".rst", ".log", ".csv"}:
            return path.read_text(encoding="utf-8", errors="ignore")
        if suffix == ".docx":
            with zipfile.ZipFile(path) as archive:
                xml = archive.read("word/document.xml").decode("utf-8", errors="ignore")
            return unescape(re.sub(r"<[^>]+>", " ", xml))
        if suffix == ".pdf":
            try:
                from pypdf import PdfReader
                text = "\n".join(page.extract_text() or "" for page in PdfReader(str(path)).pages).strip()
                if text:
                    return text
            except Exception:
                pass
            # 扫描版 PDF 无文本层时，使用本机 pdftoppm+tesseract 做受限 OCR。
            pdftoppm = shutil.which("pdftoppm")
            tesseract = shutil.which("tesseract")
            if not pdftoppm or not tesseract:
                return ""
            with tempfile.TemporaryDirectory(prefix="lingshu-taskbook-ocr-") as temp_dir:
                prefix = str(Path(temp_dir) / "page")
                rendered = subprocess.run(
                    [pdftoppm, "-r", "150", "-f", "1", "-l", "20", "-png", str(path), prefix],
                    capture_output=True, text=True, timeout=90, check=False,
                )
                if rendered.returncode != 0:
                    return ""
                pages = sorted(Path(temp_dir).glob("page-*.png"))
                chunks: list[str] = []
                for image in pages:
                    result = subprocess.run(
                        [tesseract, str(image), "stdout", "-l", "chi_sim+eng", "--psm", "6"],
                        capture_output=True, text=True, timeout=30, check=False,
                    )
                    if result.returncode == 0 and result.stdout.strip():
                        chunks.append(result.stdout.strip())
                return "\n\n".join(chunks)
        if suffix == ".xlsx":
            from openpyxl import load_workbook
            workbook = load_workbook(path, read_only=True, data_only=True)
            rows: list[str] = []
            for sheet in workbook.worksheets:
                rows.append(f"[工作表] {sheet.title}")
                for values in sheet.iter_rows(values_only=True):
                    cells = [str(value).strip() for value in values if value is not None and str(value).strip()]
                    if cells:
                        rows.append(" | ".join(cells))
            return "\n".join(rows)
        if suffix == ".pptx":
            from pptx import Presentation
            presentation = Presentation(str(path))
            slides: list[str] = []
            for index, slide in enumerate(presentation.slides, 1):
                texts = [shape.text.strip() for shape in slide.shapes if hasattr(shape, "text") and shape.text.strip()]
                if texts:
                    slides.append(f"[幻灯片 {index}]\n" + "\n".join(texts))
            return "\n\n".join(slides)
        if suffix in {".html", ".htm"}:
            raw = path.read_text(encoding="utf-8", errors="ignore")
            return unescape(re.sub(r"<script.*?</script>|<style.*?</style>|<[^>]+>", " ", raw, flags=re.I | re.S))
        if suffix == ".zip":
            allowed = {".md", ".markdown", ".txt", ".rst", ".log", ".csv", ".html", ".htm", ".docx", ".xlsx", ".pptx", ".pdf"}
            chunks: list[str] = []
            with zipfile.ZipFile(path) as archive:
                for member in archive.infolist()[:100]:
                    member_path = Path(member.filename)
                    if member.is_dir() or member_path.suffix.lower() not in allowed or member.file_size > 20 * 1024 * 1024:
                        continue
                    with tempfile.NamedTemporaryFile(prefix="lingshu-taskbook-", suffix=member_path.suffix) as extracted:
                        extracted.write(archive.read(member))
                        extracted.flush()
                        content = _read_taskbook_text(extracted.name)
                    if content.strip():
                        chunks.append(f"[附件] {member.filename}\n{content}")
            return "\n\n".join(chunks)
    except (OSError, ValueError, ImportError, zipfile.BadZipFile, subprocess.SubprocessError):
        return ""
    return ""


# 文本化工具调用检测（498e11b4 复盘）：模型把 <tool_call>/<function=…> 写进
# 正文文本时不会被框架执行——含嵌在叙述中的完整形态（如 <function=Read>
# 指向 offload 的 tool_result 文件）。命中后由主循环注入纠错提示重开一轮。
#
# DSML 变体（2026-11-28 追加）：DeepSeek 系列的原生工具标记是
# `<||DSML|| calls>`／`<｜｜DSML｜｜ invoke …>`（ASCII 双竖线与全角双竖线都会
# 出现）。provider 端解析失败时这段标记会原样落进正文，此前正则只认
# <tool_call>，于是伪调用文本留在上下文里跨轮污染。
_TEXTUAL_TOOL_CALL_RE = re.compile(
    r"<tool_call>|<function=|</function>|<[|｜]{2}\s*DSML",
    re.IGNORECASE,
)

# 陈旧 running attempt 时效：一次专家派遣最长几十秒~几分钟，超过 30 分钟仍
# running 的记录视为历史异常逃逸残留（498e11b4 复盘）。
_STALE_ATTEMPT_SECONDS = 1800


def _attempt_started_at_stale(started_at: str) -> bool:
    """陈旧 running attempt 判定：超过 30 分钟或时间戳不可解析视为 stale。"""
    try:
        started = datetime.fromisoformat(str(started_at))
    except (TypeError, ValueError):
        return True
    return (datetime.now() - started).total_seconds() > _STALE_ATTEMPT_SECONDS


def _mission_mode(target_spec: TargetSpec, goal: str, taskbook_text: str = "") -> str:
    text = f"{goal}\n{taskbook_text}".lower()
    if any(token in text for token in ("nssctf", "ctf", "题目附件", "challenge")):
        return "ctf"
    if any(token in text for token in (
        "等保测评", "等级保护测评", "等级保护", "等保三级", "等保二级",
        "gb/t 28448", "基线核查", "测评指标", "安全测评",
    )):
        return "mlps"
    if any(token in text for token in (
        "应急响应", "incident response", "incident_response", "取证",
        "日志分析", "内存镜像", "溯源", "失陷", "入侵排查", "入侵检测",
        "webshell", "网站后门", "挖矿", "勒索", "持久化后门", "权限维持",
        "安全事件", "后门排查", "木马排查",
    )):
        return "incident_response"
    pentest = any(token in text for token in ("渗透测试", "penetration test", "安全测试任务书", "授权测试", "漏洞验证"))
    if pentest and target_spec.kind != "network":
        return "hybrid_taskbook"
    if pentest or target_spec.kind == "network":
        return "authorized_pentest"
    return "ctf" if target_spec.kind != "network" else "authorized_pentest"


def _resolve_containment_approval(
    requested: bool | None, mission_mode: str,
) -> bool:
    """处置授权只在创建任务时确认：未显式传值时应急响应默认开启。

    `None` 表示调用方没有表态（CLI 未传 --containment-*、旧 API 客户端），
    此时按任务模式推断；显式 True/False 一律尊重（操作员取消勾选即不授权）。
    """
    if requested is not None:
        return bool(requested)
    return str(mission_mode or "") == "incident_response"


# 显式拒绝处置的审计事件：出现过任意一条，续跑时不得自动补授权
_CONTAINMENT_REFUSAL_EVENTS = frozenset({
    "containment_denied_not_authorized",
    "containment_approval_denied",
    "containment_consent_revoked",
})
# 创建时对处置授权表过态的审计事件（勾选/未勾选都记）：出现任意一条说明
# 该任务已在新授权流程下创建，续跑时不得把"未勾选"当成"老任务缺字段"。
_CONTAINMENT_DECISION_EVENTS = frozenset({
    "containment_consent_granted_at_creation",
    "containment_consent_declined_at_creation",
})


def _migrate_legacy_containment_consent(mission: MissionState) -> bool:
    """老 IR 任务续跑时按"应急响应默认授权"补齐处置授权。

    2026-12-13 之前创建的 IR 任务没有「创建时授权」概念，schema 迁移只会补
    false。仅在 **IR 模式 + 当前未授权 + 审计链既无创建时表态、也无显式拒绝**
    时补一次授权并写 `containment_consent_migrated`；新流程下明确不勾选或运行中
    拒绝过的任务保持拒绝。

    Returns:
        True 表示本次补齐了授权（调用方需同步进程级同意）。
    """
    if str(mission.mission_mode or "") != "incident_response":
        return False
    if mission.containment_approved:
        return False
    decisions = {str(event.action or "") for event in (mission.events or [])}
    if decisions & _CONTAINMENT_DECISION_EVENTS:
        return False
    if decisions & _CONTAINMENT_REFUSAL_EVENTS:
        return False
    mission.containment_approved = True
    mission.record(
        "system", "containment_consent_migrated",
        reason="legacy_ir_default_approval",
        note="老 IR 任务无创建时授权记录，按默认授权续跑；显式拒绝过的任务不迁移",
    )
    return True


def _default_goal_for(run_mode: str, mission_mode: str) -> str:
    """空目标时按 运行模式×任务模式 推导默认任务目标。

    fast 与 standard+ctf 维持历史默认"获取 Flag"（夺旗语义不变）；
    standard 的渗透/应急模式给出 PTES 主线评估目标。
    """
    if mission_mode == "ctf":
        return "获取 Flag"
    if mission_mode == "mlps":
        return ("完成等保等级测评：对测评对象执行安全计算环境基线核查，"
                "逐项判定符合程度并输出测评报告")
    if mission_mode == "incident_response":
        # fast 模式收到的 IR 任务同样以应急研判为目标（历史缺陷：fast+IR
        # 曾错误返回"获取 Flag"，IR 语义下没有 Flag）
        return "完成应急响应分析：定位攻击路径与影响面，固定证据，输出处置建议"
    if run_mode == "fast":
        return "获取 Flag"
    return "对授权目标完成渗透测试评估：识别并验证安全漏洞，评估风险等级，输出测试报告"


def _split_authorization_sources(
    declared_network_targets: list[str],
    authorized_target: str | None,
) -> tuple[str, list[str]]:
    """按授权来源分级声明目标（5e19dc2a 复盘）。

    用户在界面"网络授权目标"输入框显式填写的地址 = 直接授权输入，
    与纯网络任务的 target_spec.host 同级信任：启动即注册进 ScopeRegistry，
    不弹范围审批。只有任务书/描述文本里提取到、且用户没有亲手填过的
    目标才需要独立审批。

    Returns:
        (user_authorized_host, taskbook_pending_targets)：
        前者为用户输入目标的主机部分（无输入为空串）；后者为仍需审批的目标。
    """
    user_authorized_host = ""
    if authorized_target:
        user_authorized_host = normalize_target(authorized_target).host or ""
    pending = [
        item for item in declared_network_targets
        if normalize_target(item).host != user_authorized_host
    ]
    return user_authorized_host, pending


# 会话型工具的名称特征：这些工具改变/反映 MCP 服务端的会话状态。
# 动作去重缓存对它们回放旧结果会导致"陈旧 session_id + Session not found"
# 死循环（e8d94cdd / 9a045e1f 复盘：上一轮 idb_close 正常关闭会话后，下一轮
# ida_open_binary 被缓存拦截返回已销毁的 session_id），必须始终真实执行。
_SESSION_LIFECYCLE_TOOL_TOKENS = (
    "open_binary", "idb_open", "idb_close", "idb_list", "server_health",
    "create_session", "close_session", "list_sessions", "load_core",
)


def _is_session_lifecycle_tool(tool_name: str) -> bool:
    """判断工具是否为 MCP 会话生命周期/状态工具（豁免动作去重回放）。

    覆盖 Reserve 的本地包装 ida_open_binary 与 IDA/GDB MCP 的会话管理工具
    （mcp__IDA_Tool__* / mcp__GDB_Tool__*）。IDA 只读分析工具
    （decompile/survey_binary/get_bytes 等）不在此列，继续享受去重。
    """
    lowered = str(tool_name or "").lower()
    if lowered == "ida_open_binary":
        return True
    return any(token in lowered for token in _SESSION_LIFECYCLE_TOOL_TOKENS)


# 思考强度阶梯（Web 语义 off/low/medium/high；effort 值按邻近档归位）
_THINKING_LADDER = ["off", "low", "medium", "high"]

_EFFORT_TO_POSITION = {
    "none": 0, "minimal": 1, "low": 1, "medium": 2,
    "high": 3, "xhigh": 3, "max": 3,
}


def _save_agent_state_snapshot(ws_root, role: str, agent) -> None:
    """任务收尾时保存主调度智能体的对话状态快照，供终态后追问（QA）恢复。

    AgentScope 的 AgentState（完整对话上下文+压缩摘要）只存在于内存，
    offloader 仅写出不读回；任务结束后上下文随进程消失。此处把它序列化到
    工作区 ``mission/agent_state-{role}.json``，问答时反序列化即可"接上"
    原有上下文。失败仅提示（问答走素材简报兜底），绝不阻断收尾。
    """
    if not ws_root or agent is None:
        return
    state = getattr(agent, "state", None)
    if state is None or not hasattr(state, "model_dump_json"):
        return
    try:
        target = Path(ws_root) / "mission" / f"agent_state-{role}.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = state.model_dump_json()
        fd, tmp = tempfile.mkstemp(dir=str(target.parent), suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, target)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        print(f"[系统] 追问（QA）上下文快照已保存: agent_state-{role}.json")
    except Exception as exc:  # noqa: BLE001 - 快照失败不阻断收尾
        print(f"[系统] 追问（QA）上下文快照保存失败，将走素材简报兜底: {exc}")


def _downgrade_thinking_intensity(models: list) -> list[str]:
    """Token 软预算超限：把会话全部共享模型实例的思考强度降一档。

    软限制——只降档不硬停，任务继续执行。降档结果写回 model.parameters
    （驱动层每次调用现读，无需重建实例）。zhipu（thinking.type 开关，
    无中间档）降为关闭；不发送思考参数的供应商（qwen 等）跳过。
    返回降档描述列表（空列表=无可降实例）。
    """
    from core.providers import get_provider_spec, resolve_provider_thinking

    downgraded: list[str] = []
    seen: set[int] = set()
    for model in models:
        if model is None or id(model) in seen:
            continue
        seen.add(id(model))
        parameters = getattr(model, "parameters", None)
        if parameters is None:
            continue
        meta = getattr(model, "_lingshu_usage_meta", None) or {}
        provider = str(meta.get("provider") or "?")
        spec = get_provider_spec(provider) or {}
        style = str(spec.get("thinking_style") or "effort")
        if not getattr(parameters, "thinking_enable", True):
            continue        # 已是关闭状态
        if style == "none":
            continue        # 供应商不发送思考参数（qwen/llama.cpp 等）
        if style == "zhipu":
            # zhipu 只有开/关两档：降档即关闭思考
            parameters.thinking_enable = False
            downgraded.append(f"{provider}→off（仅开关两档）")
            continue
        effort = str(getattr(parameters, "reasoning_effort", "") or "")
        position = _EFFORT_TO_POSITION.get(effort, 2)
        if position <= 0:
            continue
        target = _THINKING_LADDER[position - 1]
        enable, new_effort = resolve_provider_thinking(spec, target)
        parameters.thinking_enable = enable
        parameters.reasoning_effort = new_effort
        downgraded.append(
            f"{provider}→{target}" + (f"（effort={new_effort}）" if new_effort else ""))
    return downgraded


def _fast_pending_report_hint(main_agent: Any) -> str | None:
    """快速模式：后台专家报告就绪时的下一轮注入提示（无就绪报告返回 None）。"""
    bg = getattr(main_agent, "_lingshu_bg", None)
    if not isinstance(bg, dict) or not bg.get("ready"):
        return None
    return (
        f"[系统] 有 {len(bg['ready'])} 份后台专家报告待收取，"
        "本轮必须先调用 check_experts 收取并据此决策。"
    )


def _steering_interrupt_kind(steering_state: dict[str, Any] | None) -> str:
    """对 CancelledError 来源做无副作用分类（不消费 steering 队列）。

    - "stop"：cancel 端点设置的真停止（cancel_requested=True）；
    - "intel"：send_message 路径写入的操作员新情报（queue 非空，或 pending
      存在且尚未消费）；send_message 只写 queue/pending/processed 三个字段，
      从不写 cancel_requested，因此可可靠区分；
    - "unknown"：其余来源（进程关闭等），调用方按真停止处理向上传播。
    """
    if not isinstance(steering_state, dict):
        return "unknown"
    if steering_state.get("cancel_requested"):
        return "stop"
    if steering_state.get("queue"):
        return "intel"
    pending = steering_state.get("pending")
    if pending and not steering_state.get("processed"):
        return "intel"
    return "unknown"


def _record_operator_intel(mission: MissionState, text: str) -> str:
    """登记操作员情报：先落 Evidence，再落 Fact。

    Fact 的硬约束是「必须至少引用一条有效 Evidence」。操作员情报是本系统里
    唯一由人直接提供的输入，没有工具产物可引——此前这里传空列表，add_fact
    直接抛 ValueError，把「降级继续」变成了「整单失败」（e9e3310f 复盘）。
    给它建一条 kind=operator_intel 的证据：证据不变量不失守，人类输入也进入
    证据面板与审计链。
    """
    summary = f"操作员补充情报：{text}"
    evidence = mission.add_evidence(
        "operator", "operator_intel", summary, confidence=0.9,
    )
    mission.add_fact(summary, "operator", [evidence.id], confidence=0.9)
    return evidence.id


def _bind_phase_events(
    mission: MissionState,
    event_callback: Callable[[str, dict[str, Any]], None] | None,
) -> None:
    """把阶段迁移事件绑定到当前事件出口（运行期绑定，不落盘）。

    新建任务与 resume/常驻复用都必须重绑：事件闭包属于当前回合的 SSE 订阅，
    复用一个还绑着上一回合闭包的 mission 实例，phase_change 会写进已断开的
    旧订阅。
    """
    if event_callback is None:
        return
    mission.bind_phase_callback(
        lambda previous, current, reason: event_callback(
            "phase_change",
            phase=current.value,
            previous_phase=previous.value,
            reason=reason,
            agent="system",
        ),
    )


def _bind_endpoint_events(
    mission: MissionState,
    event_callback: Callable[[str, dict[str, Any]], None] | None,
) -> None:
    """把端点登记事件绑到当前事件出口（运行期绑定，不落盘）。

    端点由专家报告确定性抽取；事件只携带新增/变更的那一条，测绘视图收到后
    重取 `/intel`，替代运行中的 20 秒轮询。
    """
    if event_callback is None:
        return
    mission.bind_endpoint_callback(
        lambda payload: event_callback(
            "endpoint_updated", agent="system", **payload,
        ),
    )


def _prior_recon_hint(
    runtime: Any,
    user_id: int | None,
    mission: MissionState,
) -> str:
    """跨任务资产索引：同目标历史侦察摘要（关闭/无记录/异常一律降级空串）。"""
    if not getattr(runtime, "cross_mission_index", False):
        return ""
    try:
        from core.asset_index import prior_context

        host = str((mission.target_spec or {}).get("host") or mission.target or "")
        return prior_context(int(user_id or 0), host)
    except Exception:  # noqa: BLE001 — 索引是增强能力，失败不阻断规划
        return ""


def _flush_judge_decisions(mission: MissionState, judge: Any) -> None:
    """把灰区裁决判决缓冲写入 mission JSON（有界，失败静默）。

    判决只用于审计与前端展示（后续可加 UI 面板）；不参与任何状态判定。
    """
    if judge is None:
        return
    try:
        decisions = judge.decisions()
    except Exception:  # noqa: BLE001
        return
    if not decisions:
        return
    try:
        mission.judge_decisions = decisions[-100:]
    except Exception:  # noqa: BLE001
        pass


async def run_mission(
    target: str,
    goal: str,
    model_ver: str | None = None,
    provider: str = "deepseek",
    qwen_tool_call_mode: str | None = None,
    event_callback: Callable[[str, dict[str, Any]], None] | None = None,
    session_id: str = "",
    input_queue: asyncio.Queue | None = None,
    initial_context: str | None = None,
    agent_tasks: set[asyncio.Task[Any]] | None = None,
    steering_state: dict[str, Any] | None = None,
    nss_context: dict[str, Any] | None = None,
    slab_context: dict[str, Any] | None = None,
    authorization_source: str = "cli",
    resume: bool = False,
    continuation: bool = False,
    restored_agent_state: Any | None = None,
    user_id: int | None = None,
    authorized_target: str | None = None,
    model_name: str | None = None,
    thinking_intensity: str = "medium",
    run_mode: str = "standard",
    fast_summary: bool = True,
    token_soft_budget: int = 0,
    mission_mode: str = "",
    auto_scope_expand: bool = False,
    c2_approved: bool = False,
    containment_approved: bool | None = None,
    root_privilege_approved: bool = False,
    target_auth: dict[str, Any] | None = None,
    existing_runtime: MissionRuntime | None = None,
    keep_runtime: bool = False,
    runtime_sink: dict[str, Any] | None = None,
) -> MissionState:
    """执行一次有明确授权范围的安全测试任务（核心工作流）。

    run_mode：
      - standard（默认）：完整渗透工作流（Recon bootstrap → Brain 计划
        → Orchestrator 主循环 → 人工审批），行为与历史版本完全一致；
      - fast：快速模式（ZCode 式）——跳过 Brain/bootstrap/假设管理/
        ScopeAuditor，由 CTF 指挥官（Captain）单 Agent 调度，经
        spawn_expert 按需唤起专家子 Agent；exploitation 审批自动预置。

    整体流程（详见各阶段注释）:
      1. 解析并规范化目标（normalize_target）
      2. 准备工作目录（归档目标安全解压）
      3. 初始题型分类（classify，供 Brain 与 Attack 参考）
      4. 初始化运行时配置与任务状态，持久化到 .TaskMemory/
  5. 创建模型与基础 Agent（Brain / Analysis）
  6. 按目标类型路由创建 Recon（网络侦察 或 文件 triage）
  7. Brain 制定战略计划（可提出题型修正建议，但无权修改）
  8. 延迟创建 Attack（等待可能的 reclassify 结果）
  9. Orchestrator 主循环调度，直至任务进入终态

    Args:
        target: 授权目标，支持 IP / IP:端口 / 主机名 / 文件路径等
        goal: 任务目标描述；为空时按 运行模式×任务模式 自动推导
            （standard 渗透/应急=评估目标，ctf/fast=获取 Flag）
        model_ver: 模型思考级别；未指定时 Zhipu 默认 Max，其它 Provider 默认 Min
        provider: 模型提供商标识；支持 deepseek、qwen 与 Web 注册的自定义 Provider
        qwen_tool_call_mode: Qwen 工具调用模式，simple（扁平低难度）或
            standard（批量嵌套）；None 时读取 QWEN_TOOL_CALL_MODE。
        event_callback: 可选事件回调，用于向外部（如 UI）转发 Agent 事件
        session_id: 会话标识符，由 API 层分配；CLI 模式下默认为空字符串
        input_queue: 用户消息输入队列，支持对话式交互；CLI 模式下默认为 None
        initial_context: 前次任务上下文摘要（"再打一次"重跑时由 API 层注入）
        agent_tasks: 当前会话活跃的 Agent reply task 注册表
        steering_state: 运行时追加指令共享状态 {"pending": str|None, "processed": bool}
        authorization_source: 审计记录中的授权入口来源（CLI 或 Agent Service）
        authorized_target: 当本地附件与网络目标同时提交时的独立网络授权目标
        c2_approved: 创建任务时是否授权 C2 持久控制（仅新建任务生效；续跑沿用
            Mission JSON 里的值，不会被本参数重新授予）
        existing_runtime: 常驻会话复用入口——上一回合留下的 MissionRuntime。
            仅当 keep_runtime=True 且内存 mission 与磁盘快照完全一致时才复用；
            不一致（外部进程改过状态）则忽略它、以磁盘为准重建。
        keep_runtime: 回合结束时保留 runtime（专家与工作区不关闭），由
            SessionRunner.recycle 负责最终释放。默认 False = 历史一次性行为。
        runtime_sink: 可选的出参容器；建壳后写入 ``{"runtime": MissionRuntime}``，
            供 api 层把常驻容器收进 _active_sessions（run_mission 返回值不变）。

    Returns:
        最终任务状态 MissionState（含 plan / flag / success 等）
    """
    model_ver = model_ver or ("Max" if provider == "zhipu" else "Min")
    # ── 1. 解析目标 ──
    # normalize_target 负责把原始输入规范化为 TargetSpec，
    # 自动识别类型（network/archive/single_file/directory）并校验授权范围。
    print(f"[系统] 解析目标: {target}")
    target_spec = normalize_target(target)
    print(f"[系统] 目标类型: {target_spec.kind}")

    # ── 2. 准备工作目录（文件目标则安全解压）──
    # 返回: 规范化目标字符串、工作目录路径、归档清单（非归档为 None）
    target_str, workdir, manifest = _prepare_workspace(target_spec)

    # ── 3. 任务模式判定、默认目标推导与初始分类 ──
    # 任务书文本先行读取：既参与任务模式判定，也参与授权范围提取。
    taskbook_text = ""
    if target_spec.original_path is not None and target_spec.kind == "single_file":
        taskbook_text = _read_taskbook_text(target_spec.original_path)
    # 先用原始目标文本（可为空）判定任务模式——网络目标不看目标文本即判
    # authorized_pentest，无循环依赖；再按 运行模式×任务模式 推导默认目标：
    # fast/ctf 维持「获取 Flag」，standard 渗透/应急给出评估目标。
    if mission_mode in {"ctf", "incident_response", "authorized_pentest",
                        "hybrid_taskbook", "mlps"}:
        mission_mode = mission_mode.strip()   # 显式指定优先（CLI/API/前端下拉）
    else:
        mission_mode = _mission_mode(target_spec, goal.strip(), taskbook_text)
    goal_text = goal.strip() or _default_goal_for(run_mode, mission_mode)
    # classify 基于目标类型 + 目标描述 + 归档清单做启发式判断，
    # 输出 primary 题型、候选题型、置信度、证据与所属阶段，
    # 供后续 Brain 规划与 Attack 技能加载使用。
    category_decision = classify(target_spec, goal_text, manifest)
    # 用户在任务说明中明确声明的服务器 IP / 域名也属于初始授权输入。
    # 典型场景：上传的应急响应任务书列出 SSH 目标与端口。对纯文本附件
    # 一并检查，避免前端只上传任务书、未将其全文复制到“任务目标”时漏掉授权。
    declared_authorization_text = goal_text
    if authorized_target:
        # 结构化参数只参与授权范围提取，不污染用户在界面填写的任务目标正文。
        declared_authorization_text += f"\n目标地址：{authorized_target}"
    declared_authorization_text += "\n" + taskbook_text
    declared_network_targets = _extract_declared_network_targets(declared_authorization_text)
    # ── 授权来源分级（5e19dc2a 复盘）──
    # 用户在界面“网络授权目标”显式输入的地址 = 直接授权输入，与纯网络任务的
    # target_spec.host 同级信任：启动即注册进 ScopeRegistry，不弹范围审批。
    # 只有任务书/描述文本里提取到、且用户没有亲手填过的目标才需要独立审批。
    user_authorized_host, taskbook_pending_targets = _split_authorization_sources(
        declared_network_targets, authorized_target,
    )
    execution_target = (
        declared_network_targets[0]
        if declared_network_targets
        else target_str
    )

    # 打印分类结果（主题型 / 候选 / 证据），方便人工审计
    print(
        f"[系统] 初始分类: primary={category_decision.primary} "
        f"(置信度={category_decision.confidence:.0%})"
    )
    if category_decision.secondary:
        print(f"[系统]   候选: {', '.join(category_decision.secondary)}")
    for ev in category_decision.evidence:
        print(f"[系统]   证据: {ev}")

    # ── 4. 运行时配置与任务状态初始化 ──
    # RuntimeConfig 从环境变量读取（API Key、命令超时等）；Web 任务按
    # user_id 划定的模型池加载注册表覆盖（普通用户=自己的私有池）。
    runtime = RuntimeConfig.from_env(user_id=user_id)
    # 灰区裁决层（三层闸门中间层）：一次任务一个实例；模型惰性构造，
    # 未命中灰区规则时零 LLM 开销。LINGSHU_JUDGE_ENABLED=0 时返回 None。
    try:
        from Tools.judge import build_shell_judge

        _shell_judge = build_shell_judge(runtime, user_id=user_id, session_id=session_id)
    except Exception:  # noqa: BLE001 — 裁决器装配失败退化为不接裁决层
        _shell_judge = None
    # Token 软预算未显式指定时沿用平台配置（LINGSHU_TOKEN_SOFT_BUDGET）
    if token_soft_budget <= 0:
        token_soft_budget = runtime.token_soft_budget
    if qwen_tool_call_mode is not None:
        selected_mode = qwen_tool_call_mode.strip().lower()
        if selected_mode not in {"simple", "standard"}:
            raise ValueError("Qwen 工具调用模式仅支持 simple 或 standard")
        runtime = replace(runtime, qwen_tool_call_mode=selected_mode)
    project_dir = Path(__file__).resolve().parent
    # 任务状态持久化：有 session_id 时使用独立会话路径，否则使用默认路径
    if session_id:
        store = MissionStore.for_session(session_id, base_dir=project_dir / ".TaskMemory" / "sessions")
    else:
        store = MissionStore(project_dir / ".TaskMemory" / "current_mission.json")

    # ── 4a. 会话事件收集器（Summary 报告数据源，CLI/API 同源）──
    # 包装事件回调同步收集 message/text_end/审批/计划等会话事件，任务收尾时
    # 交给 run_summary_report 生成报告；不依赖 api.py 的 SQLite 持久化层。
    _runtime_messages: list[dict] = []
    event_callback = _make_summary_collector(event_callback, _runtime_messages)

    # ── 4b. 崩溃恢复分支（resume=True）──
    # 从权威 Mission JSON 恢复：终态不重放；不确定动作禁止自动重放；
    # 其余从最近一次已提交 checkpoint 继续。
    _reuse_runtime = False
    if resume:
        existing = store.load()
        if existing is None:
            raise RuntimeError(f"无法恢复任务：状态文件不存在（{store.path}）")
        # 常驻复用判定：只有调用方要求保留 runtime（keep_runtime）且内存实例
        # 与磁盘快照完全一致时才复用同一对象；否则以磁盘为准重建。磁盘被
        # 外部进程改过时若复用旧实例，会在下一次 save 里把外部变更静默覆盖。
        _reuse_runtime = bool(
            keep_runtime
            and existing_runtime is not None
            and runtime_matches_disk(existing_runtime, existing)
        )
        if _reuse_runtime:
            target_mission = existing_runtime.mission
        else:
            existing_runtime = None
            target_mission = existing
        if (
            continuation
            and target_mission.phase in (Phase.COMPLETED, Phase.FAILED, Phase.CANCELLED)
        ):
            # 对话式续跑：操作员在终态会话里发了新消息，把任务重新打开再跑一轮。
            # 只在这里允许终态 → 工作阶段（受控例外），并留 mission_reopened 审计。
            previous_phase = target_mission.phase.value
            if target_mission.reopen("操作员新消息续跑"):
                print(f"[系统] 对话续跑：任务由 {previous_phase} 重开至 {target_mission.phase.value}")
        if target_mission.phase in (Phase.COMPLETED, Phase.FAILED, Phase.CANCELLED):
            print(f"[系统] 任务已处于终态 {target_mission.phase.value}，不重复执行")
            return target_mission
        if target_mission.resume_status == "uncertain":
            raise RuntimeError(
                "会话存在未确认的不确定动作，禁止自动重放；请先确认后重试"
            )
        mission = target_mission
        # 事件绑定不落盘：resume（磁盘加载）与常驻复用（内存实例）都要重绑到
        # 本回合的订阅；复用时 mission 上还留着上一回合的旧闭包。
        _bind_phase_events(mission, event_callback)
        _bind_endpoint_events(mission, event_callback)
        if not mission.mission_mode:
            mission.mission_mode = _mission_mode(target_spec, goal_text, taskbook_text)
        # 老 IR 任务续跑：创建时授权字段不存在（schema 默认 false）时按"应急响应
        # 默认授权"补齐；显式拒绝过的任务保持拒绝，并留 containment_consent_migrated。
        if _migrate_legacy_containment_consent(mission):
            print("[系统] 老应急响应任务补齐处置授权（按默认授权续跑，审计已记录）")
            if session_id:
                from Tools import Containment as _containment_resume
                _containment_resume.grant_consent(session_id)
        if not mission.declared_scope:
            mission.declared_scope = {
                "targets": list((mission.target_spec or {}).get("declared_network_targets") or declared_network_targets),
                "source": "taskbook",
            }
        mission.resume_status = "running"
        # 从持久化恢复分类决策（重解析目标仅用于推导 workdir 与授权）
        category_decision = SimpleNamespace(
            primary=mission.category_decision.get("primary", "unknown")
            if mission.category_decision else "unknown",
            secondary=mission.category_decision.get("secondary", [])
            if mission.category_decision else [],
            confidence=mission.category_decision.get("confidence", 0.0)
            if mission.category_decision else 0.0,
            scores=mission.category_decision.get("scores", {})
            if mission.category_decision else {},
            evidence=mission.category_decision.get("evidence", [])
            if mission.category_decision else [],
            stage=mission.category_decision.get("stage", "")
            if mission.category_decision else "",
        )
        print(
            f"[系统] 恢复任务: phase={mission.phase.value} "
            f"checkpoint_seq={mission.checkpoint_seq} resume_status={mission.resume_status}"
        )
    else:
        # 构建任务状态对象：记录授权信息、目标规格与分类结果
        mission = MissionState(
            session_id=session_id,
            target=target_str,
            goal=goal_text,
            authorized=True,  # 系统默认所有操作均需授权
            mission_mode=mission_mode,
            auto_scope_expand=bool(auto_scope_expand),
            # C2 授权只在创建任务时生效（作战台不提供补授权）；续跑由 Mission
            # JSON 里的值继续生效，不会被后续 kwargs 覆盖。
            c2_approved=bool(c2_approved),
            c2_approval_decision=("创建任务时授权 C2 作战" if c2_approved else ""),
            c2_approval_resolved_at=(
                datetime.now().astimezone().isoformat() if c2_approved else ""
            ),
            # 远程处置凭据（IR）：只接受等于任务目标的主机，实际校验在
            # Tools/Containment.remote_from_mission（Agent 不能自行指定主机）
            target_auth=dict(target_auth or {}),
            # 处置授权：与 C2 同源——只在创建任务时确认（应急响应默认开启），
            # 之后不可在控制台补授权。Agent 没有任何工具能写这个字段。
            containment_approved=_resolve_containment_approval(
                containment_approved, mission_mode,
            ),
            # root 提权授权：与处置授权分开（「允许动手」vs「允许以 root
            # 动手」）。默认关闭，需操作员在创建任务时显式勾选。非 root
            # 登录账号处置 www-data 属主文件时必需，否则 EACCES。
            root_privilege_approved=bool(root_privilege_approved),
            target_spec={
                "kind": target_spec.kind,
                "host": target_spec.host,
                "port": target_spec.port,
                "original_input": target_spec.original_input,
                "authorization_scope": target_spec.authorization_scope,
                "declared_network_targets": declared_network_targets,
                "authorized_target": authorized_target or "",
                "mission_mode": mission_mode,
            },
            category_decision={
                "primary": category_decision.primary,
                "secondary": category_decision.secondary,
                "confidence": category_decision.confidence,
                "scores": category_decision.scores,
                "evidence": category_decision.evidence,
                "stage": category_decision.stage,
            },
            authorization_evidence={
                "source": authorization_source,
                "scope": target_spec.authorization_scope,
                "operator_confirmation": True,  # 操作员已确认
                "declared_network_targets": declared_network_targets,
                "authorized_target": authorized_target or "",
                "declared_targets_auto_trusted": mission_mode == "ctf",
            },
            declared_scope={"targets": declared_network_targets, "source": "taskbook"},
            # 仅"任务书文本声明且用户未显式输入"的目标才需要独立范围审批；
            # 用户亲手填写的授权目标视为直接授权输入，不弹审批（5e19dc2a 复盘）。
            scope_approval_status=(
                "not_required"
                if mission_mode in {"ctf", "incident_response", "mlps"}
                else "pending" if taskbook_pending_targets else "not_required"
            ),
        )
        # 记录任务创建事件并立即持久化（防止后续异常丢失状态）
        mission.record(
            "system", "mission_created", model=f"{provider}/{model_ver}",
            qwen_tool_call_mode=(runtime.qwen_tool_call_mode if provider == "qwen" else None),
        )
        if c2_approved:
            # 授权来源可追溯：作战台不再提供逐会话授权，这里就是唯一入口。
            mission.record(
                "operator", "c2_consent_granted_at_creation",
                source="task_creation", mission_mode=mission_mode, run_mode=run_mode,
            )
        if mission.containment_approved:
            # 处置授权同样只在创建时确认：审计记录来源，进程级同意立即生效，
            # 运行中的 contain_apply 无需再弹审批。
            mission.record(
                "operator", "containment_consent_granted_at_creation",
                source="task_creation", mission_mode=mission_mode, run_mode=run_mode,
            )
            if session_id:
                from Tools import Containment as _containment_consent
                _containment_consent.grant_consent(session_id)
        elif mission.mission_mode == "incident_response":
            # IR 默认授权，因此走到这里说明操作员创建时明确取消了勾选。
            # 留痕后，续跑时的"老任务补授权"迁移不会再把它翻回 true。
            mission.record(
                "operator", "containment_consent_declined_at_creation",
                source="task_creation", mission_mode=mission_mode, run_mode=run_mode,
            )
        # root 提权授权：与处置授权分开审计（「允许动手」vs「允许以 root
        # 动手」）。未勾选时不写事件——默认就是关闭，无需留痕。
        if mission.root_privilege_approved:
            mission.record(
                "operator", "root_privilege_granted_at_creation",
                source="task_creation", mission_mode=mission_mode, run_mode=run_mode,
                target_user=str((target_auth or {}).get("user") or ""),
                note="处置通道允许在目标主机用 sudo 提权执行",
            )
        available_commands = [
            {
                key: item[key]
                for key in ("id", "command", "category", "roles", "risk", "approval_required")
            }
            for item in get_tool_catalog().snapshot()
            if item["status"] == "available"
        ]
        mission.record(
            "system",
            "tool_capability_snapshot",
            manifest_schema_version=1,
            available_commands=available_commands,
        )
        _bind_phase_events(mission, event_callback)
        _bind_endpoint_events(mission, event_callback)
        store.save(mission)

    # ── 任务复杂度（仅用于角色 ReAct 迭代配置，不限制行动或工具次数）──
    complexity = _mission_complexity(target_spec, goal_text, manifest, category_decision)
    if resume and mission.complexity in {"simple", "complex"}:
        complexity = mission.complexity
    else:
        mission.complexity = complexity
    store.save(mission)
    print(f"[系统] 任务复杂度: {complexity}，行动与工具调用均不设总次数预算")

    # ── 动态授权范围注册表 ──
    # 复用 runtime 时必须沿用同一个 scope_registry 对象：已物化的 Attack/Hunt
    # 专家持有它的引用，重建会让它们拿着旧范围继续跑（新批的授权对它们不可见）。
    if _reuse_runtime and existing_runtime.scope_registry is not None:
        scope_registry = existing_runtime.scope_registry
    else:
        scope_registry = ScopeRegistry()
        # 从持久化恢复（崩溃恢复场景）
        if mission.authorized_scope:
            scope_registry.restore(mission.authorized_scope)
    # 观测对象（攻击者基础设施）从 mission.observers 恢复元数据：
    # authorized_scope 快照里只有 IP 字符串，重启后处置引用与 UI 需要完整记录。
    # restore 幂等且保留 first_seen——处置报告按首次发现时间排序。
    for observer in mission.observers:
        scope_registry.restore_observer(observer.ip, {
            "role": observer.role,
            "evidence": observer.evidence,
            "source": observer.source,
            "first_seen": observer.first_seen,
            "last_seen": observer.last_seen,
        })
    # 无论新建还是恢复，都必须重新确认原始目标在注册表中。
    # 旧会话可能没有 authorized_scope 快照，或者快照来自范围审批前；
    # 原始 target_spec.host 是本次任务的既有授权输入，不属于范围扩展。
    if target_spec.host:
        scope_registry.add_base_target(target_spec.host)
    # 用户在界面"网络授权目标"显式输入的地址 = 直接授权输入（与
    # target_spec.host 同级信任）：无论新建还是恢复都直接注册，不属于
    # 范围审批对象（5e19dc2a 复盘）。
    if user_authorized_host:
        scope_registry.add_base_target(user_authorized_host)
    # CTF 的题目固定目标始终属于初始范围；授权渗透/混合任务书目标
    # 只有 scope_approval_status=approved 时才可注册。
    effective_mode = mission.mission_mode or mission_mode
    if effective_mode == "ctf" or mission.scope_approval_status == "approved":
        for declared_target in declared_network_targets:
            declared_spec = normalize_target(declared_target)
            if declared_spec.host:
                scope_registry.add_base_target(declared_spec.host)
    updated_scope = scope_registry.snapshot()
    if mission.authorized_scope != updated_scope:
        mission.authorized_scope = updated_scope
        store.save(mission)

    # ── 常驻运行容器（M1）：此时 mission/store/scope 已就绪，先建壳 ──
    # 只做"持有引用"，不改下方任何控制流；workspace / models / experts /
    # approval_broker 在各自创建处随后挂载（下一步接线）。
    # 迁移已完成：mission/store/workspace 的读取点全部改走 mission_runtime.*，
    # 建壳之后不再有同名局部变量（见下方 del），后续 serve_turns 拆分直接以
    # runtime 为唯一入口。

    # 注意：本作用域已有 `runtime`（RuntimeConfig），此处必须用不同名字，
    # 否则会遮蔽配置对象（workspace_mode/command_timeout 等全部失效）。
    if _reuse_runtime:
        # 常驻复用：容器本身保留（专家/工作区/MCP 句柄都在里面），只把每回合
        # 会变的东西重绑到本轮——事件出口、插话队列、模式与目标。
        mission_runtime = existing_runtime
        mission_runtime.event_callback = event_callback
        mission_runtime.scope_registry = scope_registry
        mission_runtime.steering_state = steering_state if steering_state is not None else {}
        mission_runtime.run_mode = run_mode
        mission_runtime.mission_mode = mission_runtime.mission.mission_mode or mission_mode
        mission_runtime.target = str(target or "")
        mission_runtime.goal = str(goal or "")
    else:
        mission_runtime = MissionRuntime(
            mission=mission,
            store=store,
            scope_registry=scope_registry,
            event_callback=event_callback,
            steering_state=steering_state if steering_state is not None else {},
            run_mode=run_mode,
            mission_mode=mission.mission_mode or mission_mode,
            target=str(target or ""),
            goal=str(goal or ""),
        )
    # 迁移护栏：销毁局部绑定后，任何漏改的 `store.` / `mission.` 读写都会
    # 立刻抛 NameError，而不是静默读旧对象。mission 放到最后一段，是因为
    # resume 分支的 `mission = existing` 会在建壳之前重新赋值——建壳之后
    # runtime 拿到的已是最终对象，此时销毁局部绑定才安全。
    if runtime_sink is not None:
        runtime_sink["runtime"] = mission_runtime
    elif keep_runtime and not _reuse_runtime:
        # 保留 runtime 却没人接住它：GC 回收不了 MCP/shell 句柄，会泄漏。
        # 这是接线错误（api 层必须同时传 runtime_sink），记一行便于排查。
        print(
            "[系统] keep_runtime=True 但未提供 runtime_sink：常驻容器无人持有",
            flush=True,
        )
    del store, mission

    # ── v0.3.0：Workspace v2 标识 ──
    # CLI 模式（无 session_id）生成任务级 mission_id，保证 workspace 隔离；
    # 角色会话 ID 统一为 {mission_id}-{role}，offload 落到各自分区。
    ws_service = get_workspace_service()
    if not session_id:
        mission_id = uuid.uuid4().hex[:12]
    else:
        mission_id = session_id
    use_v2_workspace = runtime.workspace_mode == "local"
    if use_v2_workspace:
        mission_runtime.mission.workspace_id = ws_service.workspace_id(user_id, mission_id)
        # 安全检查点镜像写入工作区 mission/checkpoint.json（权威 JSON 的原子副本）
        mission_runtime.store.bind_checkpoint_path(ws_service.checkpoint_path(user_id, mission_id))
    if not resume:
        mission_runtime.store.save(mission_runtime.mission)

    # ── 人工审批协调器（首次进入攻击阶段前的人工闸门） ──
    approval_broker = _ApprovalBroker(event_callback, input_queue)
    # 常驻容器挂载点 1/4：审批 broker 必须跨回合存活，否则挂起的审批会随
    # 回合结束丢失。挂载后读取方仍用局部变量，行为不变。
    mission_runtime.approval_broker = approval_broker
    if run_mode == "fast" and mission_runtime.mission.mission_mode == "ctf":
        # 快速模式：CTF 靶机为短生命周期沙箱，exploitation 审批自动预置
        # （审计可追溯）。**仅限 ctf**——fast 同样支持 incident_response 与
        # 授权渗透，那两类场景自动放行 WebShell 写/执行在语义上不成立：
        # 取证要求只读保全，授权渗透要求人工闸门。
        if not mission_runtime.mission.exploitation_approved:
            mission_runtime.mission.exploitation_approved = True
            mission_runtime.mission.exploitation_approval_status = "approved"
            mission_runtime.mission.exploitation_approval_decision = "fast_mode_auto_approved"
            mission_runtime.mission.record(
                "system", "exploitation_auto_approved_fast_mode",
                reason="快速模式预置审批（CTF 沙箱场景）",
            )
            mission_runtime.store.save(mission_runtime.mission)
    elif run_mode == "fast":
        # 非 ctf 的 fast 任务保持未审批：需审批的动作（AntSword 写/执行等）
        # 会被拒，属 fail-safe。fast 没有审批请求工具，不提供自动放行。
        mission_runtime.mission.record(
            "system", "exploitation_auto_approval_skipped",
            mission_mode=mission_runtime.mission.mission_mode,
            reason="仅 ctf 快速模式自动预置利用审批",
        )

    # 任务书声明的网络目标采用惰性范围审批（5e19dc2a 复盘）：启动不再阻塞
    # 等待人工决议，本地附件分析/Brain 规划先行；首次需要网络侦察/攻击时由
    # Orchestrator 经 ensure_scope_approved 发起审批。用户显式输入的目标已
    # 预授权，不进入审批。pending 随任务持久化，恢复后同样生效。
    scope_denied = False
    if (
        not resume
        and mission_mode in {"authorized_pentest", "hybrid_taskbook"}
        and taskbook_pending_targets
    ):
        mission_runtime.mission.record(
            "system",
            "scope_approval_deferred",
            targets=list(taskbook_pending_targets),
            note="启动不阻塞；首次网络动作前经 ensure_scope_approved 惰性审批",
        )
        mission_runtime.store.save(mission_runtime.mission)

    async def ensure_scope_approved() -> bool:
        """惰性范围审批：首次真正需要访问未预授权的声明目标时才请求人工审批。

        幂等语义（可被 dispatch_recon / dispatch_attack 反复调用）：
        - 所有声明目标均已进入授权范围（用户显式输入 / CTF 固定目标 /
          此前已批准 / 动态扩容）→ 直接放行，并把残留的 pending 收敛为
          approved 落库（兼容修复 5e19dc2a 等存量悬空会话）；
        - 存在未授权声明目标且状态 pending → 弹出审批（API 走 SSE、CLI 走
          终端），按人工决议登记范围并持久化；
        - denied → 拒绝。
        """
        targets = sorted({
            *(str(item) for item in (mission_runtime.mission.declared_scope or {}).get("targets") or []),
            *declared_network_targets,
        })
        unauthorized = [
            item for item in targets
            if not scope_registry.is_target_allowed(item)
        ]
        if not unauthorized:
            if mission_runtime.mission.scope_approval_status == "pending":
                mission_runtime.mission.scope_approval_status = "approved"
                if not mission_runtime.mission.scope_approval_decision:
                    mission_runtime.mission.scope_approval_decision = "声明目标均已预授权"
                mission_runtime.mission.scope_approval_resolved_at = datetime.now().astimezone().isoformat()
                mission_runtime.store.save(mission_runtime.mission)
                if event_callback is not None:
                    event_callback(
                        "approval_resolved",
                        approved=True,
                        decision=mission_runtime.mission.scope_approval_decision,
                        approval_type="scope",
                        agent="system",
                    )
            return mission_runtime.mission.scope_approval_status != "denied"
        if mission_runtime.mission.scope_approval_status == "denied":
            return False
        if not mission_runtime.mission.scope_approval_requested_at:
            mission_runtime.mission.scope_approval_requested_at = datetime.now().astimezone().isoformat()
            mission_runtime.store.save(mission_runtime.mission)
        scope_result = await approval_broker.request(
            "任务书声明了网络执行目标，需要确认本轮允许访问的范围。",
            {
                "approval_type": "scope",
                "target": mission_runtime.mission.target,
                "goal": mission_runtime.mission.goal,
                "scope_request": {
                    "targets": unauthorized,
                    "source": "taskbook",
                    "actions": ["recon", "service_enum"],
                },
            },
        )
        approved = bool(scope_result.get("approved"))
        mission_runtime.mission.scope_approval_status = "approved" if approved else "denied"
        mission_runtime.mission.scope_approval_decision = str(
            scope_result.get("decision") or ("批准" if approved else "拒绝")
        )
        mission_runtime.mission.scope_approval_resolved_at = datetime.now().astimezone().isoformat()
        if approved:
            for declared_target in unauthorized:
                declared_spec = normalize_target(declared_target)
                if declared_spec.host:
                    scope_registry.add_base_target(declared_spec.host)
            mission_runtime.mission.authorized_scope = scope_registry.snapshot()
            mission_runtime.store.checkpoint(mission_runtime.mission, "scope_approval_approved")
        else:
            mission_runtime.store.save(mission_runtime.mission)
        return approved

    # ── P0：Brain 前能力预检 ──
    capability_preflight = _capability_preflight(
        mission_runtime.mission.mission_mode or mission_mode,
        target_spec,
        str((mission_runtime.mission.category_decision or {}).get("primary") or category_decision.primary),
    )
    if scope_denied:
        capability_preflight.update({
            "status": "blocked",
            "message": "任务书网络范围未获批准；禁止启动网络 Recon/Attack，只能安全收尾或等待重新授权。",
        })
    mission_runtime.mission.record("system", "capability_preflight", **capability_preflight)
    mission_runtime.store.save(mission_runtime.mission)

    def _push_target_info(extra: dict | None = None) -> None:
        """向 SSE 订阅者推送靶机信息快照。"""
        if event_callback is not None:
            active_hypotheses = [
                item for item in mission_runtime.mission.hypotheses
                if item.status not in {"rejected", "confirmed"}
            ]
            current_hypothesis = next(
                (item for item in reversed(active_hypotheses) if item.status == "testing"),
                active_hypotheses[-1] if active_hypotheses else None,
            )

            def hypothesis_payload(item: Any) -> dict[str, Any]:
                return {
                    "id": item.id,
                    "statement": item.statement,
                    "status": item.status,
                    "confidence": item.confidence,
                    "supporting_evidence": list(item.supporting_evidence),
                    "opposing_evidence": list(item.opposing_evidence),
                    "related_actions": list(item.related_actions),
                    "next_validation": item.next_validation,
                    "updated_at": item.updated_at,
                }

            payload = {
                "target": mission_runtime.mission.target,
                "goal": mission_runtime.mission.goal,
                "mission_mode": mission_runtime.mission.mission_mode,
                "category_decision": mission_runtime.mission.category_decision,
                "declared_scope": mission_runtime.mission.declared_scope,
                "authorized_scope": mission_runtime.mission.authorized_scope,
                "scope_approval_status": mission_runtime.mission.scope_approval_status,
                "scope_approval_decision": mission_runtime.mission.scope_approval_decision,
                "capability_preflight": capability_preflight,
                "phase": mission_runtime.mission.phase.value,
                "exploitation_approved": mission_runtime.mission.exploitation_approved,
                "exploitation_approval_status": mission_runtime.mission.exploitation_approval_status,
                "exploitation_approval_decision": mission_runtime.mission.exploitation_approval_decision,
                "exploitation_approval_requested_at": mission_runtime.mission.exploitation_approval_requested_at,
                "exploitation_approval_resolved_at": mission_runtime.mission.exploitation_approval_resolved_at,
                "hypotheses": [hypothesis_payload(item) for item in active_hypotheses[-12:]],
                "active_hypothesis": (
                    hypothesis_payload(current_hypothesis) if current_hypothesis else None
                ),
                "findings_count": len(mission_runtime.mission.findings),
                "flag": mission_runtime.mission.flag,
            }
            if extra:
                payload.update(extra)
            event_callback("target_info", **payload)

    # ── 输入队列消费者（API 模式下处理用户实时指令） ──
    steering = steering_state if steering_state is not None else {"pending": None, "processed": False, "queue": []}
    steering.setdefault("queue", [])

    def _next_steering_input() -> str | None:
        queue = steering.setdefault("queue", [])
        if queue:
            value = str(queue.pop(0))
            steering["pending"] = queue[0] if queue else None
            steering["processed"] = True
            return value
        pending = steering.get("pending")
        if pending and not steering.get("processed"):
            steering["pending"] = None
            steering["processed"] = True
            return str(pending)
        return None

    async def input_hook(user_input: str) -> None:
        """运行时追加指令入口：写入 steering_state 供主循环消费。"""
        queue = steering.setdefault("queue", [])
        queue.append(user_input)
        steering["pending"] = queue[0]
        steering["processed"] = False

    consumer_task: asyncio.Task | None = None
    if input_queue is not None:
        async def _poll_input_queue() -> None:
            """持续轮询 input_queue，每 2 秒检查一次新消息。"""
            try:
                while True:
                    try:
                        user_input = await asyncio.wait_for(
                            input_queue.get(), timeout=2.0,
                        )
                        # 若正挂起人工审批，该输入是对审批的答复
                        if approval_broker.feed(user_input):
                            continue
                        # 缓存未被审批消费的消息（审批挂起时可回看）
                        approval_broker.stash_input(user_input)
                        await input_hook(user_input)
                    except asyncio.TimeoutError:
                        continue  # 无新消息，继续轮询
            except asyncio.CancelledError:
                pass  # 任务被取消，正常退出

        consumer_task = asyncio.create_task(_poll_input_queue())

    process_tracker, process_tracker_token = bind_process_tracker()
    active_agent_tasks = agent_tasks if agent_tasks is not None else set()
    agent_tasks_token = bind_agent_tasks(active_agent_tasks)
    # 常驻容器挂载点（任务注册表）：必须在最终集合确定后挂载——构造 runtime
    # 时它还可能是 None，挂默认空集会让 SessionRunner.busy() 永远为 False，
    # 空闲回收就会在有后台任务时误判。此处覆盖为同一个 set 对象。
    mission_runtime.agent_tasks = active_agent_tasks
    expert_roster_token = None
    tool_json_token = None
    action_lifecycle_token = None
    attack = None
    reserve = None
    # 工作区句柄只存 mission_runtime.workspace（默认 None，异常路径 summary
    # 读到的就是它）；try 内正常赋值，不再有同名局部变量。
    try:
        def _record_tool_json_failure(evidence: dict[str, Any]) -> None:
            mission_runtime.mission.record("system", "tool_json_validation_failed", **evidence)
            tool_name = str(evidence.get("tool_name") or "unknown")
            signature, _ = compute_tool_signature(
                tool_name, mission_runtime.mission.target,
                {"arguments_sha256": str(evidence.get("arguments_sha256") or "")},
            )
            action = mission_runtime.mission.begin_action(
                signature, tool_name, mission_runtime.mission.target,
                {"arguments_preview": str(evidence.get("arguments_preview") or "")},
                context="严格 JSON/schema 参数校验", retry_count=1,
            )
            mission_runtime.mission.finish_action(
                action, status="failure",
                result=str(evidence.get("error") or "工具参数校验失败"),
                result_valid=False, failure_type="parameter",
                failure_reason=str(evidence.get("error") or "工具参数校验失败"),
                resolution="modify_parameters",
            )
            mission_runtime.store.save(mission_runtime.mission)
            if event_callback is not None:
                event_callback(
                    "system_notice",
                    content="模型连续两次生成无效工具参数，已阻止工具执行并进入安全收尾。",
                    agent="system",
                )

        tool_json_token = bind_tool_json_failure_handler(_record_tool_json_failure)

        # 第二批统一执行闭环：StrictJSONToolkit 是 Function Tool 与 MCP 的共同
        # 入口。在这里做程序级签名、缓存命中、失败路径与有限 Retry 决策，
        # 不增加 LLM 调用，也不向 Prompt 注入完整历史。
        lifecycle_exempt_tools = {
            "complete_mission", "view_mission_state", "ListPlan", "AddPlan",
            "UpdatePlan", "DeletePlan", "SubmitPlan",
            "request_exploitation_approval", "request_scope_expansion",
            "manage_hypothesis",
        }

        def _action_lifecycle(stage: str, payload: dict[str, Any]) -> dict[str, Any]:
            if stage == "before":
                tool_name = str(payload.get("tool_name") or "")
                parameters = dict(payload.get("parameters") or {})
                if tool_name in lifecycle_exempt_tools:
                    return {"decision": "execute"}
                signature, fields = compute_tool_signature(
                    tool_name, mission_runtime.mission.target, parameters,
                )
                previous = next((
                    item for item in reversed(mission_runtime.mission.action_history)
                    if item.signature == signature
                ), None)
                hypothesis_id = str(parameters.get("hypothesis_id") or "")
                hypothesis = next((
                    item for item in mission_runtime.mission.hypotheses if item.id == hypothesis_id
                ), None) if hypothesis_id else None
                if hypothesis is not None and hypothesis.status == "rejected":
                    mission_runtime.mission.record(
                        "system", "action_path_stopped", tool=tool_name,
                        signature=signature, hypothesis_id=hypothesis.id,
                    )
                    mission_runtime.store.save(mission_runtime.mission)
                    _push_target_info()
                    return {
                        "decision": "blocked",
                        "message": (
                            f"[停止路径] Hypothesis {hypothesis.id} 已被 rejected，"
                            "禁止继续执行关联动作。请切换到其他有效 Hypothesis。"
                        ),
                    }
                # 会话型工具（IDA/GDB 打开/关闭/健康检查等）不回放缓存结果：
                # 上一次"成功"里的 session_id 可能已被关闭，回放会让 Agent
                # 拿着死会话陷入 Session not found 死循环。仍然记录动作与
                # 失败路径，只是每次都真实执行。
                if previous is not None and previous.status in {"success", "cached"} \
                        and previous.result_valid \
                        and not _is_session_lifecycle_tool(tool_name):
                    cached = mission_runtime.mission.begin_action(
                        signature, tool_name, fields["target"], parameters,
                        context=fields["context"], endpoint=fields["endpoint"],
                        method=fields["method"], payload=fields["payload"],
                        command=fields["command"], hypothesis_id=hypothesis_id,
                        decision="cached",
                    )
                    mission_runtime.mission.finish_action(
                        cached, status="cached", result=previous.result_summary,
                        result_valid=True,
                    )
                    if cached.hypothesis_id and previous.result_summary:
                        evidence = mission_runtime.mission.add_evidence(
                            previous.tool, "cached_tool_result",
                            previous.result_summary, confidence=0.7,
                        )
                        current_hypothesis = next((
                            item for item in mission_runtime.mission.hypotheses
                            if item.id == cached.hypothesis_id
                        ), None)
                        if current_hypothesis is not None:
                            mission_runtime.mission.update_hypothesis(
                                current_hypothesis.id,
                                status=(
                                    "supported" if has_success_signal(previous.result_summary)
                                    else "testing"
                                ),
                                supporting_evidence=[evidence.id],
                                action_id=cached.id,
                            )
                    mission_runtime.store.save(mission_runtime.mission)
                    _push_target_info()
                    return {
                        "decision": "cached",
                        "message": (
                            f"[Action Dedup] 相同动作已成功执行，复用 {previous.id} 的有效结果：\n"
                            f"{previous.result_summary[:4000]}"
                        ),
                    }
                if previous is not None and previous.status == "running":
                    # 陈旧 running attempt 自动过期（498e11b4 复盘）：旧版本异常
                    # 逃逸会把 attempt 永久留在 running 态，导致同签名动作被
                    # already_running 无限期阻断。判定陈旧则收敛为失败并放行
                    # 本次执行；否则维持并发阻断。
                    if _attempt_started_at_stale(str(previous.started_at)):
                        mission_runtime.mission.finish_attempt(
                            previous, "failure",
                            "陈旧 running attempt 自动过期（历史异常逃逸残留）",
                        )
                        mission_runtime.mission.record(
                            "system", "stale_attempt_expired",
                            attempt_id=previous.id, tool=tool_name,
                        )
                        mission_runtime.store.save(mission_runtime.mission)
                    else:
                        mission_runtime.mission.record(
                            "system", "action_duplicate_blocked", tool=tool_name,
                            signature=signature, previous_action_id=previous.id,
                            reason="already_running",
                        )
                        mission_runtime.store.save(mission_runtime.mission)
                        _push_target_info()
                        return {
                            "decision": "blocked",
                            "message": f"[Action Dedup] 相同动作 {previous.id} 仍在执行，禁止并发重放。",
                        }

                matching_failures = [
                    item for item in mission_runtime.mission.failed_paths if item.signature == signature
                ]
                retry_count = max(
                    (item.retry_count for item in matching_failures), default=-1,
                ) + 1 if matching_failures else 0
                if matching_failures:
                    last_failure = matching_failures[-1]
                    retry_allowed = (
                        last_failure.failure_type == "transient"
                        and retry_count <= MAX_ACTION_RETRIES
                    )
                    if not retry_allowed:
                        resolution = last_failure.resolution
                        if hypothesis is not None:
                            mission_runtime.mission.update_hypothesis(
                                hypothesis.id,
                                # 调度、协议、记忆后端和阶段闸门故障不代表
                                # 假设被证伪；只有明确反证才改变假设状态。
                                status="rejected" if last_failure.failure_type == "hypothesis_rejected"
                                else hypothesis.status,
                                next_validation=(
                                    "切换 Hypothesis"
                                    if resolution in {"fallback", "stop_path"}
                                    else hypothesis.next_validation
                                ),
                            )
                        mission_runtime.mission.record(
                            "system", "action_duplicate_blocked", tool=tool_name,
                            signature=signature, failed_path_id=last_failure.id,
                            failure_type=last_failure.failure_type,
                            resolution=resolution,
                        )
                        mission_runtime.store.save(mission_runtime.mission)
                        _push_target_info()
                        return {
                            "decision": "blocked",
                            "message": (
                                f"[Action Dedup] 相同动作曾失败（{last_failure.failure_type}: "
                                f"{last_failure.failure_reason}），策略={resolution}。"
                                "请修改参数/前置条件，或切换 Tool、方法或 Hypothesis；禁止原样重放。"
                            ),
                        }
                action = mission_runtime.mission.begin_action(
                    signature, tool_name, fields["target"], parameters,
                    context=fields["context"], endpoint=fields["endpoint"],
                    method=fields["method"], payload=fields["payload"],
                    command=fields["command"], hypothesis_id=hypothesis_id,
                    retry_count=retry_count,
                    decision="retry" if matching_failures else "execute",
                )
                # running 动作和 testing 假设在工具真正开始前先持久化并推送，
                # 页面才能实时显示“当前正在验证什么”。
                mission_runtime.store.save(mission_runtime.mission)
                _push_target_info()
                return {"decision": "execute", "action_id": action.id}

            action_id = str(payload.get("action_id") or "")
            action = next((
                item for item in reversed(mission_runtime.mission.action_history) if item.id == action_id
            ), None)
            if action is None:
                return {}
            result = str(payload.get("result") or "")
            if payload.get("cancelled"):
                mission_runtime.mission.finish_action(
                    action, status="interrupted", result=result,
                    result_valid=False,
                )
                mission_runtime.store.save(mission_runtime.mission)
                _push_target_info()
                return {}
            raised = bool(payload.get("raised") or payload.get("tool_error"))
            # F6 排障落库：工具结果正文不进 session_messages（tool_call_end 的
            # output 恒为空串），补一条尾部摘要事件供排障检索（成败都记）。
            if result.strip():
                event_callback(
                    "tool_result_summary",
                    tool=action.tool,
                    action_id=action.id,
                    tail=result[-300:],
                )
            failure_type, reason, resolution = classify_failure(result, raised=raised)
            if failure_type is None and result.strip():
                mission_runtime.mission.finish_action(
                    action, status="success", result=result, result_valid=True,
                )
                if action.hypothesis_id:
                    evidence = mission_runtime.mission.add_evidence(
                        action.tool, "tool_result", result[:4000], confidence=0.7,
                    )
                    hypothesis = next((
                        h for h in mission_runtime.mission.hypotheses if h.id == action.hypothesis_id
                    ), None)
                    if hypothesis is not None:
                        mission_runtime.mission.update_hypothesis(
                            hypothesis.id,
                            status="supported" if has_success_signal(result) else "testing",
                            supporting_evidence=[evidence.id],
                            confidence=(
                                min(1.0, hypothesis.confidence + 0.15)
                                if has_success_signal(result) else hypothesis.confidence
                            ),
                            action_id=action.id,
                        )
            else:
                failure_type = failure_type or "method"
                hypothesis_failure = failure_type == "hypothesis_rejected"
                if action.hypothesis_id and result.strip() and hypothesis_failure:
                    evidence = mission_runtime.mission.add_evidence(
                        action.tool, "tool_failure", result[:4000], confidence=0.7,
                    )
                    try:
                        mission_runtime.mission.update_hypothesis(
                            action.hypothesis_id,
                            opposing_evidence=[evidence.id], action_id=action.id,
                        )
                    except ValueError:
                        pass
                mission_runtime.mission.finish_action(
                    action, status="failure", result=result or "工具未返回有效结果",
                    result_valid=False, failure_type=failure_type,
                    failure_reason=reason or "工具未返回有效结果",
                    resolution=resolution or "fallback",
                )
            mission_runtime.store.save(mission_runtime.mission)
            _push_target_info()
            return {}

        action_lifecycle_token = bind_action_lifecycle_handler(_action_lifecycle)

        # ── v0.3.0：获取会话 Workspace（LocalWorkspace + 业务目录）──
        # 同一会话所有内部 Agent 共享同一 Workspace：
        #   - offloader：压缩上下文与超限工具结果卸载（角色分区）
        #   - scoped_shell artifacts 根：完整工具输出落盘
        # 任务结束时不删除磁盘数据；TTL 仅关闭 MCP/释放对象。
        # legacy 模式（LINGSHU_WORKSPACE_MODE=legacy）跳过：旧行为使用
        # 全局 WorkDir，仅用于打开旧会话。
        if use_v2_workspace:
            # 常驻容器挂载点 3/4：工作区句柄跨回合复用，不随回合重建。
            # 已删除局部变量——读取方一律走 mission_runtime.workspace。
            # 复用时不重新 get：已物化专家的 offloader/artifact_root 在构造时
            # 绑定了这个句柄，换对象等于让它们写进已关闭的旧工作区。keep_runtime
            # 路径全程 pin 住，缓存条目不会被 idle 清理掉。
            if not (_reuse_runtime and mission_runtime.workspace is not None):
                mission_runtime.workspace = await ws_service.get(user_id, mission_id)
            await ws_service.pin(user_id, mission_id)
            ws_root = ws_service.workspace_dir(user_id, mission_id)
        else:
            mission_runtime.workspace = None
            ws_root = None

        # 所有 Shell/MCP 的相对路径均绑定在 WorkDir：v2 为会话隔离目录，
        # legacy 为原有任务 workdir。项目根只保留代码与只读 Skills。
        command_workdir = ws_root if ws_root is not None else workdir

        # 角色绑定端点（provider/model），未绑定的角色分档回退主模型；
        # 声明先于 _role_tier_scale，避免任何提前调用的 NameError
        _role_binding_endpoints: dict[str, tuple[str, Any]] = {}

        def _role_context(role: str):
            return build_agent_context_config(
                role, tier_scale=_role_tier_scale(role),
            ) if use_v2_workspace else None

        def _role_tier_scale(role: str) -> float:
            """角色实际生效模型的端点分档（绑定模型优先，未绑定用主模型）。"""
            binding = _role_binding_endpoints.get(role)
            p, m = binding if binding else (provider, model_name)
            return context_tier_scale(provider=p, model_name=m)

        def _win_chars(role: str, base_chars: int) -> int:
            """按角色分档放大字符窗口（派遣上下文/计划注入）。"""
            return int(base_chars * _role_tier_scale(role))

        # ── 5. 模型与基础 Agent ──
        # Qwen 启动前必须核对 llama.cpp 实际加载的模型。只有服务端唯一模型
        # 才允许替代不存在的配置别名，并将解析结果写入审计链。
        if provider == "qwen":
            resolved_model, alias_resolved = await resolve_qwen_model(runtime)
            if alias_resolved:
                configured_model = runtime.qwen_model
                runtime = replace(runtime, qwen_model=resolved_model)
                mission_runtime.mission.record(
                    "system",
                    "model_alias_resolved",
                    provider="qwen",
                    configured_model=configured_model,
                    resolved_model=resolved_model,
                )
                mission_runtime.store.save(mission_runtime.mission)
                if event_callback is not None:
                    event_callback(
                        "model_alias_resolved",
                        provider="qwen",
                        configured_model=configured_model,
                        resolved_model=resolved_model,
                        agent="system",
                    )

        # 创建共享模型；Qwen 的纯文本温度沿用这里的配置，工具调用由模型
        # 适配层固定为 0.1。
        model = create_model(
            provider=provider,
            model=model_name,
            thinking_intensity=thinking_intensity,
            temperature=None,
            config=runtime,
        )
        # Token 用量归属：主模型标注 main（各未分工角色共用此实例）。
        set_usage_context(model, user_id, session_id or mission_id, "main")
        # ── 用户级 Agent 模型分工（Web 任务）──
        # 普通用户可为每个 Agent 角色单独指定模型；未绑定/绑定失效的角色
        # 沿用上面的共享主模型。summary 角色在收尾阶段（run_summary_report）
        # 自行读取绑定，这里不预构建。
        role_models: dict[str, Any] = {}
        if user_id is not None:
            try:
                _bindings = {
                    role: binding
                    for role, binding in get_agent_model_bindings(user_id).items()
                    if role != "summary"
                }
            except Exception as exc:  # noqa: BLE001 - 分工表读取失败不阻断任务
                _bindings = {}
                logger.warning("读取用户 %s 的 Agent 模型分工失败: %s", user_id, exc)
            if _bindings:

                def _build_role_model(r_provider, r_model, r_intensity):  # noqa: ANN001
                    return create_model(
                        provider=r_provider,
                        model=r_model,
                        thinking_intensity=r_intensity,
                        temperature=None,
                        config=runtime,
                    )

                role_models, _model_warnings = resolve_role_models(
                    _bindings, _build_role_model, model, thinking_intensity,
                )
                # 分工端点快照（角色分档用）：provider/model 对
                _role_binding_endpoints = {
                    role: (str(b.get("provider") or ""), b.get("model"))
                    for role, b in _bindings.items()
                }
                for _warning in _model_warnings:
                    logger.warning("[模型分工] %s", _warning)
                    print(f"[系统] [模型分工] {_warning}")
                mission_runtime.mission.record(
                    "system", "agent_model_assignment",
                    roles={
                        role: {
                            "provider": binding.get("provider"),
                            "model": binding.get("model"),
                            "resolved": role in role_models,
                        }
                        for role, binding in _bindings.items()
                    },
                )
                mission_runtime.store.save(mission_runtime.mission)

        def _role_model(role: str):
            """角色绑定的模型实例；未绑定时回退共享主模型。

            返回前更新用量归属标签：分工实例按当前角色标注（同组合被多
            角色共享时标签取最后使用者，token 的用户归属不受影响）。
            """
            selected_model = role_models.get(role, model)
            set_usage_context(
                selected_model, user_id, session_id or mission_id, role,
            )
            return selected_model

        # 常驻容器挂载点 4/4：模型实例。`_role_model` 只是解析器（返回
        # role_models 里的共享实例 + 打用量标签），因此这里挂的是同一批引用，
        # 不需要记忆化。挂载后熔断退避状态随 runtime 存活，续跑不再从零开始。
        mission_runtime.models = {**role_models, "primary": model}

        _user_is_superadmin = (
            user_id is not None and get_user_role(user_id) == "superadmin"
        )
        # 视觉模型只在文件/视觉题型存在实际需求时创建；网络任务不会再因空
        # Workspace 默认承担额外模型和 schema 上下文。
        vision_model = None
        initial_categories = {
            str(category_decision.primary or "unknown"),
            *[str(item) for item in category_decision.secondary],
        }
        visual_signal = any(term in goal_text.lower() for term in (
            "image", "screenshot", "qr", "图片", "截图", "二维码", "图像",
        ))
        needs_vision = (
            target_spec.kind != "network"
            or visual_signal
            or bool(initial_categories.intersection({"forensics", "misc", "osint", "ai-ml"}))
        )
        if needs_vision:
            # 视觉模型由模型注册表驱动：任意登记了多模态模型（vision_models）
            # 的启用配置均可充当；未登记时回退 .env 的 DeepSeek 视觉模型。
            try:
                vision_model = create_vision_model(
                    runtime,
                    owner_user_id=user_id,
                    owner_is_superadmin=_user_is_superadmin,
                )
                set_usage_context(
                    vision_model, user_id, session_id or mission_id, "vision",
                )
            except Exception as exc:  # noqa: BLE001 - 视觉失败不阻断任务
                logger.warning("视觉模型初始化失败，本任务不挂载视觉工具: %s", exc)

        # 图片只允许来自本会话 Workspace；文件类任务还允许其上传/解压目录。
        # API 网络任务不暴露共享 WorkDir，防止跨会话读取扫描产物。
        vision_roots: tuple[Path, ...]
        if target_spec.kind == "network" and ws_root is not None:
            vision_roots = (Path(ws_root),)
        else:
            vision_roots = tuple(dict.fromkeys(
                path for path in (Path(workdir), Path(ws_root) if ws_root else None)
                if path is not None
            ))
        # Brain 通过 SubmitPlan 一次原子提交完整计划，避免 Qwen 长工具参数
        # 被拆成多次 AddPlan 后留下半份持久化状态。
        rag_service = get_rag_service(project_dir)

        async def _ensure_knowledge_context(consumer: str, focus: str = "") -> str:
            """按当前状态检索/复用知识，并持久化有界参考 Context。"""
            request = build_retrieval_request(
                mission_runtime.mission, consumer=consumer, focus=focus,
            )
            if not request["needed"]:
                print(
                    f"[RAG] 是否触发=否，注入目标={consumer}，"
                    f"原因={request['reason']}"
                )
                # 当前状态已无知识缺口时让旧 Context 失效，防止 context_layers
                # 继续注入上一阶段的参考内容。审计事件仍保留历史可追溯性。
                mission_runtime.mission.knowledge_context = {
                    **request, "status": "skipped", "context": "",
                    "result_count": 0, "filtered_count": 0, "sources": [],
                }
                mission_runtime.mission.record(
                    "system", "rag_skipped", consumer=consumer,
                    reason=request["reason"],
                )
                mission_runtime.store.save(mission_runtime.mission)
                return ""

            cached = mission_runtime.mission.knowledge_context
            if (
                cached.get("cache_key") == request["cache_key"]
                and cached.get("status") in {"ready", "empty", "error"}
            ):
                context = str(cached.get("context") or "")
                print(
                    "[RAG] 是否缓存命中=是，是否复用已有 Knowledge Context=是，"
                    f"注入目标={consumer}，"
                    f"过滤后数量={int(cached.get('filtered_count') or 0)}"
                )
                mission_runtime.mission.record(
                    "system", "rag_cache_hit", consumer=consumer,
                    cache_key=request["cache_key"],
                    filtered_count=int(cached.get("filtered_count") or 0),
                )
                if context:
                    print(f"[RAG] 是否进入 Context=是，注入到={consumer}")
                    mission_runtime.mission.record(
                        "system", "rag_context_injected", consumer=consumer,
                        cache_hit=True,
                    )
                mission_runtime.store.save(mission_runtime.mission)
                return context

            print(
                f"[RAG] 是否触发=是，注入目标={consumer}，"
                f"原因={request['reason']}"
            )
            print(f"[RAG] Query={request['query'].replace(chr(10), ' | ')}")
            try:
                if not rag_service.started:
                    await rag_service.start()
                if not rag_service.available:
                    raise RuntimeError(rag_service.error or "知识库不可用")
                retrieved = await rag_service.retrieve_context(
                    request["query"],
                    **_knowledge_caps(context_tier_scale(
                        provider=provider, model_name=model_name,
                    )),
                )
                context = str(retrieved.get("context") or "")
                mission_runtime.mission.knowledge_context = {
                    **request,
                    **retrieved,
                    "status": "ready" if context else "empty",
                }
                mission_runtime.mission.record(
                    "system", "rag_retrieved", consumer=consumer,
                    reason=request["reason"], query=request["query"],
                    result_count=int(retrieved.get("result_count") or 0),
                    filtered_count=int(retrieved.get("filtered_count") or 0),
                    cache_key=request["cache_key"],
                )
                print(
                    f"[RAG] 检索结果数量={int(retrieved.get('result_count') or 0)}，"
                    f"过滤后数量={int(retrieved.get('filtered_count') or 0)}，"
                    "是否缓存命中=否"
                )
                if context:
                    print(f"[RAG] 是否进入 Context=是，注入到={consumer}")
                    mission_runtime.mission.record(
                        "system", "rag_context_injected", consumer=consumer,
                        cache_hit=False,
                    )
                else:
                    print("[RAG] 是否进入 Context=否，原因=过滤后无结果")
                mission_runtime.store.save(mission_runtime.mission)
                return context
            except Exception as exc:  # RAG 是可选参考层，失败不阻断主任务
                mission_runtime.mission.knowledge_context = {
                    **request, "status": "error", "context": "",
                    "result_count": 0, "filtered_count": 0, "sources": [],
                    "error": str(exc)[:500],
                }
                mission_runtime.mission.record(
                    "system", "rag_retrieval_failed", consumer=consumer,
                    reason=request["reason"], error=str(exc)[:500],
                )
                mission_runtime.store.save(mission_runtime.mission)
                logger.warning("[RAG] 检索失败，已安全降级: %s", exc)
                return ""
        # AgentWorld 等本地 Qwen 对扁平参数工具更可靠；标准模式用于验证
        # 嵌套批量工具协议。DeepSeek 始终保持原子 SubmitPlan。
        qwen_flat_plan_tools = (
            provider == "qwen" and runtime.qwen_tool_call_mode == "simple"
        )
        if run_mode != "fast":
            brain_tools = (
                [create_add_plan_tool(mission_runtime.mission, mission_runtime.store, event_callback, default_origin="brain")]
                if qwen_flat_plan_tools
                else [create_submit_plan_tool(mission_runtime.mission, mission_runtime.store, event_callback)]
            )
            brain = create_brain_agent(
                _role_model("brain"),
                tools=brain_tools,
                # Qwen 的逐条 AddPlan 通常需要 4~8 次登记加一次正文输出。
                max_iters=(15 if qwen_flat_plan_tools else _max_react_iters(
                    target_spec.kind, "brain", complexity, thinking=model_ver,
                )),
                # 检索由 run_mission 在首轮 Recon 后确定性执行并显式注入，避免
                # agentic middleware 是否被模型调用不可观测及 Brain/Attack 重复检索。
                rag_middleware=None,
                plan_tool_mode="item" if qwen_flat_plan_tools else "batch",
                # 计划阶段枚举随任务模式切换：IR 用 ir_* 四阶段，否则渗透五阶段
                mission_mode=mission_runtime.mission.mission_mode,
                offloader=mission_runtime.workspace,
                context_config=_role_context("brain"),
                state=build_role_agent_state(mission_id, "brain") if use_v2_workspace else None,
            )
        else:
            brain = None
        # O10：Analysis 单实例被 Attack/Reserve 双方委托，Agent state 无并发
        # 保护——共享锁保证前台 Attack 与后台 Reserve 的研判串行化。
        # 常驻复用：锁必须跨回合同一把——复用后的 Attack/Reserve 仍指向同一个
        # Analysis 实例，每回合新建锁等于把互斥悄悄失效。
        if mission_runtime.analysis_lock is None:
            mission_runtime.analysis_lock = asyncio.Lock()
        analysis_lock = mission_runtime.analysis_lock
        _reused_analysis = (
            mission_runtime.experts.get("analysis") if _reuse_runtime else None
        )
        if _reused_analysis is not None:
            # 复用的 Attack/Reserve 工厂闭包里持有的就是上一回合的 Analysis
            # 实例；这里若另建一个，两队人会用同一份 agent_state 各写各的。
            analysis = _reused_analysis
        else:
            analysis = LazyAgent(
                ANALYSIS_EXPERT,
                lambda: create_analysis_agent(
                    _role_model("analysis"),
                    offloader=mission_runtime.workspace,
                    context_config=_role_context("analysis"),
                    state=(
                        build_role_agent_state(mission_id, "analysis")
                        if use_v2_workspace else None
                    ),
                    mission_mode=mission_mode,
                ),
            )

        # ── 6. Recon / Triage 路由 ──
        # 文件目标默认先做 ArtifactTriage，但只要文件/任务书声明了网络目标，
        # 同时挂载 NetworkRecon；后续由 Orchestrator 的 dispatch_recon(route=...)
        # 决定继续本地分析还是进入授权网络侦察，不再把 Recon 永久锁死为 Triage。
        network_recon = None
        artifact_recon = None
        if target_spec.kind == "network":
            network_recon = create_network_recon_agent(
                _role_model("recon"), execution_target, command_workdir, runtime.command_timeout,
                scope_registry=scope_registry,
                max_iters=_max_react_iters("network", "recon", complexity, thinking=model_ver),
                offloader=mission_runtime.workspace,
                context_config=_role_context("recon"),
                state=build_role_agent_state(mission_id, "recon") if use_v2_workspace else None,
                artifact_root=ws_root,
                vision_model=vision_model,
                vision_roots=vision_roots,
                judge=_shell_judge,
                include_intel=(
                    mission_mode in {"mlps", "authorized_pentest", "hybrid_taskbook"}
                    and any(
                        get_intel_keys(user_id, platform)
                        for platform in ("fofa", "hunter", "shodan", "zoomeye")
                    )
                ),
                include_cve_search=bool(re.search(r"\bCVE-\d{4}-\d+\b", goal_text, re.IGNORECASE)),
            )
            recon = network_recon
        else:
            triage_categories = set(initial_categories)
            if "unknown" in triage_categories:
                triage_categories.update({"forensics", "reverse", "misc"})
            artifact_recon = create_artifact_triage_agent(
                _role_model("triage"), workdir, project_dir, runtime.command_timeout,
                max_iters=_max_react_iters(target_spec.kind, "recon", complexity, thinking=model_ver),
                offloader=mission_runtime.workspace,
                context_config=_role_context("recon"),
                state=build_role_agent_state(mission_id, "recon") if use_v2_workspace else None,
                artifact_root=ws_root,
                vision_model=vision_model,
                vision_roots=vision_roots,
                capability_categories=triage_categories,
                category_decision={
                    "primary": category_decision.primary,
                    "secondary": category_decision.secondary,
                },
                judge=_shell_judge,
            )
            recon = artifact_recon
            if declared_network_targets:
                network_recon = create_network_recon_agent(
                _role_model("recon"), execution_target, command_workdir, runtime.command_timeout,
                    scope_registry=scope_registry,
                    max_iters=_max_react_iters("network", "recon", complexity, thinking=model_ver),
                    offloader=mission_runtime.workspace,
                    context_config=_role_context("recon"),
                    state=build_role_agent_state(mission_id, "recon-network") if use_v2_workspace else None,
                    artifact_root=ws_root,
                    vision_model=vision_model,
                    vision_roots=vision_roots,
                    judge=_shell_judge,
                    include_intel=(
                        mission_mode in {"mlps", "authorized_pentest", "hybrid_taskbook"}
                        and any(
                            get_intel_keys(user_id, platform)
                            for platform in ("fofa", "hunter", "shodan", "zoomeye")
                        )
                    ),
                    include_cve_search=bool(re.search(r"\bCVE-\d{4}-\d+\b", goal_text, re.IGNORECASE)),
                )

        if run_mode == "fast":
            # ── 快速模式：跳过 bootstrap 侦察与 Brain 规划 ──
            # 初始分类即执行分类（指挥官可随时 spawn 其它角色纠错）；
            # 阶段直接推进到 ANALYSIS（ANALYSIS→COMPLETED/FAILED 均合法迁移）。
            mission_runtime.mission.plan = (
                f"快速模式：单指挥官调度。目标：{mission_runtime.mission.target}；"
                f"初始题型：{category_decision.primary}。"
            )
            _, expert_section = build_expert_assignments(
                category_decision.primary, target_spec.kind, mission_runtime.mission.plan, recon.name,
            )
            mission_runtime.mission.title = prefix_session_title(
                mission_runtime.mission.session_id,
                build_mission_title(
                    category_decision.primary, target_spec.kind,
                    mission_runtime.mission.goal, mission_runtime.mission.plan,
                    mission_runtime.mission.mission_mode,
                ),
            )
            mission_runtime.mission.record("system", "fast_mode_plan_skipped", category=category_decision.primary)
            mission_runtime.mission.record("system", "session_title_created", title=mission_runtime.mission.title)
            if event_callback is not None:
                event_callback("session_title", title=mission_runtime.mission.title, agent="system")
            expert_roster_token = bind_expert_roster()
            if mission_runtime.mission.mission_mode == "incident_response":
                mission_runtime.mission.transition(Phase.IR_IDENTIFICATION, "应急响应：进入研判定位阶段")
            else:
                mission_runtime.mission.transition(Phase.RECON, "快速模式跳过战略规划")
                mission_runtime.mission.transition(Phase.ANALYSIS, "快速模式直接进入执行")
            mission_runtime.store.save(mission_runtime.mission)
            _push_target_info()
        elif resume and mission_runtime.mission.plan_items and mission_runtime.mission.phase != Phase.PLANNING:
            # O7：断点续跑且权威 JSON 已有计划与进度——跳过 Brain 重规划。
            # 重跑规划有三重代价：一整轮规划 token；SubmitPlan 批量替换语义
            # 会把已执行到一半的 plan_items 状态（completed/failed）重置回
            # pending；收尾的阶段迁移（→RECON→ANALYSIS）会造成阶段回退。
            # 专家名册仍需绑定（进程重启后 roster 令牌丢失）。
            mission_runtime.mission.record(
                "system", "brain_planning_skipped_on_resume",
                plan_items=len(mission_runtime.mission.plan_items), phase=mission_runtime.mission.phase.value,
            )
            mission_runtime.store.save(mission_runtime.mission)
            expert_roster_token = bind_expert_roster()
            print(
                f"[Brain] 续跑检测：已有 {len(mission_runtime.mission.plan_items)} 项计划"
                f"（phase={mission_runtime.mission.phase.value}），跳过重规划，沿用持久化计划与进度。"
            )
        else:
            # ── 6b. 首轮 Recon/Triage 与二次分类 ──
            # 在 Attack/Reserve 创建前完成一次真实侦察，使接受后的分类能够直接
            # 决定后续专家名称、Skill 与类别工具。恢复任务不重复执行该动作。
            if not resume:
                bootstrap_attempt = mission_runtime.mission.begin_attempt(
                    "recon",
                    recon.name,
                    mission_runtime.mission.target,
                    {"focus": "首轮最小化侦察与题型确认"},
                )
                try:
                    if (
                        mission_runtime.mission.scope_approval_status == "denied"
                        and mission_runtime.mission.mission_mode in {"authorized_pentest", "hybrid_taskbook"}
                        and (mission_runtime.mission.declared_scope or {}).get("targets")
                    ):
                        # 范围被拒绝时不启动任何网络命令；复用降级分支生成可审计报告，
                        # 让 Brain/Orchestrator 进入安全收尾路径。
                        raise AgentMaxIterationsError("任务书网络范围审批未通过")
                    bootstrap_report = await run_expert_reply_with_continuation(
                        recon,
                        UserMsg(
                            name="Orchestrator",
                            content=(
                                f"授权目标：{mission_runtime.mission.target}\n"
                                "本轮重点：执行首轮最小化侦察，确认协议、文件魔法或题型强信号。\n"
                                "只收集决定题型和下一步所需的最少证据；取得明确证据后立即输出报告。"
                            ),
                        ),
                        prefix="[Recon] ",
                        on_event=event_callback,
                        label="Recon",
                    ) or "[Recon] 未返回文本结果"
                except AgentMaxIterationsError as exc:
                    # 降级而非中止：首轮侦察超迭代只代表本轮未产出有效报告，
                    # 记录 information_gain="none" 后继续流程，信息缺口由
                    # Orchestrator 的聚焦补侦（dispatch_recon）接管补齐。
                    mission_runtime.mission.finish_attempt(
                        bootstrap_attempt,
                        "failure",
                        str(exc),
                        information_gain="none",
                    )
                    mission_runtime.store.checkpoint(mission_runtime.mission, "bootstrap_recon_max_iters")
                    mission_runtime.mission.record(
                        "system",
                        "bootstrap_recon_max_iters_degraded",
                        error=str(exc),
                    )
                    bootstrap_report = (
                        "[Recon] 首轮侦察达到最大推理迭代次数，本轮未产出有效报告。\n"
                        "本轮无任何新证据或事实；沿用启动时初始分类继续流程，"
                        "关键信息缺口交由后续聚焦补侦补充。"
                    )
                    print(f"[系统] 首轮 Recon 超迭代，已降级继续（聚焦补侦接管）：{exc}")
                except asyncio.CancelledError:
                    mission_runtime.mission.finish_attempt(
                        bootstrap_attempt,
                        "interrupted",
                        "首轮 Recon 被用户指令或停止请求中断",
                    )
                    mission_runtime.store.checkpoint(mission_runtime.mission, "bootstrap_recon_interrupted")
                    # cf6adcd1 复盘：操作员情报在 bootstrap 阶段到达时，此前无条件
                    # re-raise 会把任务整单取消——主循环尚未启动、无人消费该中断，
                    # api 层一律记"任务已被用户取消"。对齐 Brain 规划段的三态处理：
                    # 真停止/未知来源才向上传播；有新情报则降级继续——情报登记为
                    # fact 供 Brain 规划使用，steering 队列保留给 Orchestrator
                    # 首次调度时的 _check_steering 快速路径注入。
                    if _steering_interrupt_kind(steering) != "intel":
                        raise
                    new_intel = str(
                        (steering.get("queue") or [None])[0]
                        or steering.get("pending")
                        or ""
                    )
                    _record_operator_intel(mission_runtime.mission, new_intel)
                    bootstrap_report = (
                        "[Recon] 首轮侦察被操作员新情报中断。\n"
                        "本轮已完成的工具产物与证据保留；操作员情报已登记为任务事实，"
                        "行动指挥将在后续调度中直接使用。"
                    )
                    mission_runtime.mission.record("system", "bootstrap_recon_steering_degraded")
                    mission_runtime.store.save(mission_runtime.mission)
                    if event_callback is not None:
                        event_callback(
                            "message",
                            content=(
                                "已接收操作员新情报，首轮侦察已中断；情报已登记，"
                                "行动指挥将在后续调度中使用。"
                            ),
                            agent="system",
                            event_type="agent_acknowledged",
                        )
                    print(
                        "[系统] 首轮 Recon 被操作员新情报中断，已降级继续"
                        f"（情报已登记，交行动指挥使用）：{new_intel[:80]}"
                    )
                else:
                    category_decision, reclassification, evidence = _commit_recon_reclassification(
                        mission_runtime.mission,
                        category_decision,
                        bootstrap_report,
                        recon.name,
                    )
                    information_gain = (
                        "high" if reclassification.accepted
                        else "medium" if reclassification.signals
                        else "low"
                    )
                    mission_runtime.mission.finish_attempt(
                        bootstrap_attempt,
                        "success",
                        bootstrap_report,
                        [evidence.id],
                        information_gain,
                    )
                    mission_runtime.store.checkpoint(mission_runtime.mission, "bootstrap_recon_classified")
                    print(
                        f"[系统] Recon 后分类: primary={category_decision.primary} "
                        f"accepted={reclassification.accepted}；{reclassification.reason}"
                    )

            # ── 6c. ArtifactTriage 后动态发现网络目标 ──
            # 归档任务常在启动时无法从压缩包元数据提取目标，目标会在首轮
            # ArtifactTriage 报告中出现。此时不能继续把网络侦察锁在 Iris 上。
            if network_recon is None and not resume:
                discovered_targets = _extract_declared_network_targets(bootstrap_report)
                if discovered_targets:
                    mission_runtime.mission.record(
                        "Orchestrator", "network_targets_discovered",
                        targets=discovered_targets, source="artifact_triage_report",
                    )
                    declared_network_targets = sorted(set(declared_network_targets) | set(discovered_targets))
                    mission_runtime.mission.declared_scope = {
                        **(mission_runtime.mission.declared_scope or {}),
                        "targets": declared_network_targets,
                        "source": "taskbook_or_artifact_triage",
                    }
                    approved_targets = False
                    if mission_runtime.mission.mission_mode == "ctf":
                        approved_targets = True
                    elif mission_runtime.mission.mission_mode in {"authorized_pentest", "hybrid_taskbook"}:
                        mission_runtime.mission.scope_approval_status = "pending"
                        mission_runtime.mission.scope_approval_requested_at = datetime.now().astimezone().isoformat()
                        mission_runtime.store.save(mission_runtime.mission)
                        dynamic_scope_result = await approval_broker.request(
                            "ArtifactTriage 在任务书/附件中发现网络目标，需要确认是否允许启动 NetworkRecon。",
                            {
                                "approval_type": "scope",
                                "target": mission_runtime.mission.target,
                                "goal": mission_runtime.mission.goal,
                                "scope_request": {
                                    "targets": discovered_targets,
                                    "source": "artifact_triage_report",
                                    "actions": ["network_recon", "service_enum"],
                                },
                            },
                        )
                        approved_targets = bool(dynamic_scope_result.get("approved"))
                        mission_runtime.mission.scope_approval_decision = str(
                            dynamic_scope_result.get("decision") or ("批准" if approved_targets else "拒绝")
                        )
                        mission_runtime.mission.scope_approval_resolved_at = datetime.now().astimezone().isoformat()
                        mission_runtime.mission.scope_approval_status = "approved" if approved_targets else "denied"
                    if approved_targets:
                        for candidate in discovered_targets:
                            candidate_spec = normalize_target(candidate)
                            if candidate_spec.host:
                                scope_registry.add_base_target(candidate_spec.host)
                        mission_runtime.mission.authorized_scope = scope_registry.snapshot()
                        mission_runtime.store.checkpoint(mission_runtime.mission, "dynamic_network_scope_approved")
                        execution_target = discovered_targets[0]
                        network_recon = create_network_recon_agent(
                            _role_model("recon"), execution_target, command_workdir, runtime.command_timeout,
                            scope_registry=scope_registry,
                            max_iters=_max_react_iters("network", "recon", complexity, thinking=model_ver),
                            offloader=mission_runtime.workspace,
                            context_config=_role_context("recon"),
                            state=build_role_agent_state(mission_id, "recon-network") if use_v2_workspace else None,
                            artifact_root=ws_root,
                            vision_model=vision_model,
                            vision_roots=vision_roots,
                            judge=_shell_judge,
                            include_intel=(
                                mission_mode in {"mlps", "authorized_pentest", "hybrid_taskbook"}
                                and any(
                                    get_intel_keys(user_id, platform)
                                    for platform in ("fofa", "hunter", "shodan", "zoomeye")
                                )
                            ),
                            include_cve_search=bool(re.search(r"\bCVE-\d{4}-\d+\b", goal_text, re.IGNORECASE)),
                        )
                        print(f"[系统] 已动态挂载 NetworkRecon，目标：{execution_target}")
                    else:
                        scope_denied = True
                        mission_runtime.store.save(mission_runtime.mission)
                        print("[系统] 网络目标范围未获批准，NetworkRecon 保持禁用")

            # 首轮 Recon 后再判断知识缺口，保证 Query 使用最终分类与真实 Facts。
            # 该 Context 是参考知识，不写入 Facts/Evidence。
            brain_knowledge_context = await _ensure_knowledge_context(
                "Brain",
                "基于首轮 Recon 的最终分类与信息缺口制定下一步分析、验证和回退计划",
            )

            # ── 7. Brain 战略规划（使用 Recon 后最终分类）──
            # 把授权目标、任务目标与初始分类打包成提示词，交给 Brain 制定阶段计划。
            # 设计要点：Brain 只能「建议」修正题型（proposed_category + reason），
            # 最终修正需由 Orchestrator 审批，防止单一 Agent 越权篡改任务类型。
            plan_prompt = (
                f"授权目标：{mission_runtime.mission.target}\n"
                f"任务目标：{mission_runtime.mission.goal}\n\n"
                f"任务模式：{mission_runtime.mission.mission_mode}\n"
                f"声明范围：{json.dumps(mission_runtime.mission.declared_scope, ensure_ascii=False)}\n"
                f"有效范围：{json.dumps(mission_runtime.mission.authorized_scope, ensure_ascii=False)}\n"
                f"能力预检：{json.dumps(capability_preflight, ensure_ascii=False)}\n\n"
                f"## 题型分析（系统最终分类）\n"
                f"目标类型：{target_spec.kind}\n"
                f"当前题型：{category_decision.primary}\n"
                f"置信度：{category_decision.confidence:.0%}\n"
                f"证据：{'; '.join(category_decision.evidence)}\n"
                f"结构化 Facts：{'; '.join(item.content for item in mission_runtime.mission.facts[-8:]) or '暂无'}\n"
            )
            if declared_network_targets:
                plan_prompt += (
                    "用户任务说明中明确声明并已自动授权的网络目标："
                    f"{', '.join(declared_network_targets)}\n"
                )
            if category_decision.secondary:
                plan_prompt += f"候选题型：{', '.join(category_decision.secondary)}\n"
            if initial_context:
                plan_prompt += (
                    f"\n## 前次任务上下文（同一目标重跑，供参考以避开失败路径）\n"
                    f"{initial_context}\n"
                )
            if brain_knowledge_context:
                plan_prompt += (
                    "\n## Knowledge Context（本地知识库参考，不是当前目标事实/证据）\n"
                    f"{brain_knowledge_context}\n"
                    "只能把以上内容作为候选方法和检查清单；所有判断仍需由当前任务的 "
                    "Facts/Evidence 验证。\n"
                )
            # P0-C：Brain 规划前注入历史成功经验（仅参考，不写入 Facts/Evidence）。
            # 长期记忆可能为空或文件损坏，安全降级为空字符串不阻断规划。
            try:
                experience_hint = get_experience_hint()
            except Exception:
                experience_hint = ""
            if experience_hint:
                plan_prompt += (
                    "\n## 历史成功经验（仅参考，须以当前目标真实证据核验，"
                    "不得直接当作已验证事实）\n"
                    f"{experience_hint}\n"
                )
                mission_runtime.mission.record("Brain", "experience_injected", source="agentic_memory")
            # 跨任务资产索引：同目标历史侦察可直接复用（只读注入，不并入台账）
            prior_hint = _prior_recon_hint(runtime, user_id, mission_runtime.mission)
            if prior_hint:
                plan_prompt += (
                    "\n## 历史侦察摘要（同一目标的历史任务，可直接复用已有结论，"
                    "但须以当前任务证据复核；不要重复扫描已确认的端口/服务）\n"
                    f"{prior_hint}\n"
                )
                mission_runtime.mission.record(
                    "Brain", "prior_recon_injected", source="asset_index",
                )
            plan_prompt += (
                "\n你的任务：\n"
                "基于上述事实制定可审计的阶段计划。\n"
                "先用 SubmitPlan 工具一次性提交 4~8 条结构化计划，再输出计划正文。\n"
                "若证据不足，请在计划中加入「重新分类检查点」。\n"
                "若你认为题型需要修正，请输出结构化建议（proposed_category + reason）。\n"
                "不得擅自修改正式题型，修正需由 Orchestrator 审批。"
            )

            # 流式调用 Brain，实时打印前缀 [Brain] 并转发事件。
            # Brain 通过 SubmitPlan 原子登记 plan_items（一次持久化并推送前端）。
            # 规划阶段同样允许操作员插话：不能因为此时尚未进入 Orchestrator
            # 循环，就让新情报被取消事件吞掉。
            plan_text = ""
            while True:
                try:
                    plan_result = await run_interruptible_agent_reply(
                        brain,
                        UserMsg(name="user", content=plan_prompt),
                        prefix="[Brain] ",
                        on_event=event_callback,
                    )
                    plan_text = plan_result.get_text_content() or ""
                    break
                except AgentMaxIterationsError:
                    if not mission_runtime.mission.plan_items:
                        raise
                    # Qwen 在系统已登记降级计划后仍可能继续空调用。计划本身已
                    # 持久化且不包含任何攻击动作，可以安全进入 Recon。
                    plan_text = "模型未能输出计划正文，已使用系统登记的保守阶段计划。"
                    mission_runtime.mission.record(
                        "system",
                        "brain_max_iters_after_plan_fallback",
                        provider=provider,
                    )
                    mission_runtime.store.save(mission_runtime.mission)
                    break
                except asyncio.CancelledError:
                    if steering.get("cancel_requested"):
                        raise
                    new_intel = _next_steering_input()
                    if not new_intel:
                        raise
                    plan_prompt += (
                        "\n\n## 操作员中途补充的新情报\n"
                        f"{new_intel}\n"
                        "请立即基于此情报更新后续计划；已有计划条目无需重复登记。"
                    )
                    if event_callback is not None:
                        event_callback(
                            "message",
                            content="已接收操作员新情报，正在据此更新战略计划。",
                            agent=brain.name,
                            event_type="agent_acknowledged",
                        )
            # 保存计划文本（无输出时回退到内置四阶段计划）
            mission_runtime.mission.plan = plan_text or "使用内置四阶段计划"
            category_decision = _review_brain_category(mission_runtime.mission, category_decision, mission_runtime.mission.plan)
            mission_runtime.store.save(mission_runtime.mission)
            phase_experts, expert_section = build_expert_assignments(
                category_decision.primary,
                target_spec.kind,
                mission_runtime.mission.plan,
                recon.name,
            )
            mission_runtime.mission.plan = f"{mission_runtime.mission.plan.rstrip()}\n\n{expert_section}"
            for item in mission_runtime.mission.plan_items:
                item["expert"] = phase_experts.get(
                    str(item.get("phase") or ""),
                    "Alex - 行动指挥专家",
                )
            mission_runtime.mission.title = prefix_session_title(
                mission_runtime.mission.session_id,
                build_mission_title(
                    category_decision.primary,
                    target_spec.kind,
                    mission_runtime.mission.goal,
                    mission_runtime.mission.plan,
                    mission_runtime.mission.mission_mode,
                ),
            )
            mission_runtime.mission.record("Brain", "plan_created", plan_items_count=len(mission_runtime.mission.plan_items))
            mission_runtime.mission.record("Brain", "session_title_created", title=mission_runtime.mission.title)
            if event_callback is not None:
                event_callback("session_title", title=mission_runtime.mission.title, agent="Brain")
                event_callback("message", content=expert_section, agent=brain.name)
                push_plan_update(mission_runtime.mission, event_callback)
            # Brain 完成作战计划后再启用专家名册；后续角色首次调用时加入专家团。
            expert_roster_token = bind_expert_roster()
            # 状态机保持合法迁移；首轮 Recon 已在规划前完成，因此随即进入 ANALYSIS，
            # Orchestrator 只有在信息不足时才再次派遣 Recon。
            if mission_runtime.mission.mission_mode == "incident_response":
                mission_runtime.mission.transition(Phase.IR_IDENTIFICATION, "应急响应：进入研判定位阶段")
            else:
                mission_runtime.mission.transition(Phase.RECON, "战略计划已制定")
                if mission_runtime.mission.findings:
                    mission_runtime.mission.transition(Phase.ANALYSIS, "首轮 Recon 证据与二次分类已完成")
            mission_runtime.store.save(mission_runtime.mission)  # 每步都持久化，保证崩溃可恢复
            _push_target_info()   # 首次推送靶机信息
            print(f"[Brain] 作战计划\n{mission_runtime.mission.plan}\n")

        # ── 8. 专家按需加载 ──
        # Orchestrator 的 dispatch_* 接口保持不变；真实 Attack/Reserve/ScopeAuditor
        # 只在首次被派遣时构造。未使用的专家不会加载 Skill、MCP 或 Tool schema。
        capability_context = "\n".join([
            mission_runtime.mission.goal[:1500],
            mission_runtime.mission.plan[:5000],
            *[item.content[:500] for item in mission_runtime.mission.facts[-8:]],
        ])

        def _current_attack_capability_context() -> str:
            """在 Attack 真正懒加载时读取最新 WebShell/CVE 证据。"""
            # 端点分档（2026-11-15 一刀切排查）：字符 ×scale、条数最多 ×2
            scale = _role_tier_scale("attack")
            chars = int(800 * scale)
            count = int(20 * max(1.0, min(2.0, scale)))
            short_count = int(12 * max(1.0, min(2.0, scale)))
            return "\n".join([
                mission_runtime.mission.goal[:int(1500 * scale)],
                mission_runtime.mission.plan[:int(5000 * scale)],
                *[item.content[:chars] for item in mission_runtime.mission.facts[-count:]],
                # EvidenceRecord 保存的是摘要字段；这里在 Attack 懒加载前汇总
                # 最新证据，不能按 FactRecord 的 content 字段读取。
                *[str(item.summary or "")[:chars] for item in mission_runtime.mission.evidence_records[-count:]],
                *[str(item.get("report") or "")[:chars] for item in mission_runtime.mission.findings[-short_count:]],
                *[str(item.get("report") or "")[:chars] for item in mission_runtime.mission.attack_chain[-short_count:]],
            ])

        async def _load_attack_agent():
            mission_runtime.mission.record(
                "system", "agent_capability_loaded",
                role="attack", category=(mission_runtime.mission.category_decision or {}).get("primary"),
            )
            mission_runtime.store.save(mission_runtime.mission)
            current_capability_context = _current_attack_capability_context()
            # Metasploit 按任务路由暴露：授权渗透/混合任务书模式，或
            # 目标/计划/事实中存在明确 CVE 编号（利用证据）时才开放。
            framework_allowed = (
                getattr(mission_runtime.mission, "mission_mode", "")
                in {"authorized_pentest", "hybrid_taskbook"}
                or bool(re.search(r"CVE-\d{4}-\d+", current_capability_context))
            )
            return await create_attack_agent(
                _role_model("attack"),
                analysis,
                execution_target,
                project_dir,
                runtime.command_timeout,
                category_decision=mission_runtime.mission.category_decision,
                scope_registry=scope_registry,
                max_iters=_max_react_iters(
                    target_spec.kind, "attack", complexity, len(mission_runtime.mission.plan_items),
                    thinking=model_ver,
                ),
                # Attack 使用 MissionState 中共享的有界 Knowledge Context；
                # 新知识缺口由 Orchestrator 调度前的 provider 按状态指纹刷新。
                rag_middleware=None,
                expert_context=mission_runtime.mission.plan[:_win_chars("attack", 2000)],
                event_callback=mission_runtime.emit,
                offloader=mission_runtime.workspace,
                context_config=_role_context("attack"),
                state=(
                    build_role_agent_state(mission_id, "attack")
                    if use_v2_workspace else None
                ),
                artifact_root=ws_root,
                exploitation_approved=lambda: mission_runtime.mission.exploitation_approved,
                vision_model=vision_model,
                vision_roots=vision_roots,
                forensic_roots=vision_roots,
                target_kind=target_spec.kind,
                capability_context=current_capability_context,
                enable_framework=framework_allowed,
                command_workdir=command_workdir,
                mission=mission_runtime.mission,
                store=mission_runtime.store,
                analysis_lock=analysis_lock,
                judge=_shell_judge,
            )

        # 常驻复用：已挂载的专家直接取回，不再重建 LazyAgent——物化过的
        # Attack/Reserve（MCP、Skill、工具 schema）是续跑冷启动的大头。
        # 复用时工厂闭包指向同一 runtime 与本任务对象，语义不变；题型若在
        # 上一回合后发生变化，按最新 expert_name 重置（不物化，只改名）。
        _reused_attack = (
            mission_runtime.experts.get("attack") if _reuse_runtime else None
        )
        if _reused_attack is not None:
            attack = _reused_attack
            _expert_name = attack_expert_name(
                str((mission_runtime.mission.category_decision or {}).get("primary") or "unknown"),
                target_spec.kind,
                mission_runtime.mission.plan[:_win_chars("attack", 2000)],
            )
            if getattr(attack, "name", "") != _expert_name:
                _dropped = await attack.reset(name=_expert_name)
                if _dropped is not None:
                    await close_attack_agent(_dropped)
        else:
            attack = LazyAgent(
                attack_expert_name(
                    str((mission_runtime.mission.category_decision or {}).get("primary") or "unknown"),
                    target_spec.kind,
                    mission_runtime.mission.plan[:_win_chars("attack", 2000)],
                ),
                _load_attack_agent,
            )

        async def _on_category_changed(
            previous: str,
            current: str,
            reason: str,
        ) -> None:
            """题型切换后使 Attack 在下一轮加载新专家与对应技能集。"""
            replacement_name = attack_expert_name(
                current,
                target_spec.kind,
                _current_attack_capability_context(),
            )
            previous_agent = await attack.reset(name=replacement_name)
            if previous_agent is not None:
                await close_attack_agent(previous_agent)
            mission_runtime.mission.title = build_mission_title(
                current,
                target_spec.kind,
                mission_runtime.mission.goal,
                "\n".join(str(item.content) for item in mission_runtime.mission.facts[-8:]),
                mission_runtime.mission.mission_mode,
            )
            mission_runtime.mission.record(
                "system", "attack_agent_reconfigured_for_category",
                previous=previous, current=current, agent=replacement_name,
                reason=reason,
            )
            mission_runtime.mission.record(
                "system", "session_title_category_reclassified",
                previous=previous, current=current, title=mission_runtime.mission.title,
            )
            mission_runtime.store.save(mission_runtime.mission)
            if event_callback is not None:
                event_callback("session_title", title=mission_runtime.mission.title, agent="system")
                event_callback(
                    "message",
                    agent="system",
                    content=(
                        f"题型已切换：{previous} → {current}；"
                        f"后续攻击专家已切换为 {replacement_name}。"
                    ),
                )

        dynamic_debug_needed = any(term in capability_context.lower() for term in (
            "gdb", "动态调试", "动态验证", "运行时", "core dump", "核心转储",
        ))

        async def _load_reverse_agent():
            mission_runtime.mission.record(
                "system", "agent_capability_loaded",
                role="reserve", gdb=dynamic_debug_needed,
            )
            mission_runtime.store.save(mission_runtime.mission)
            return await create_reverse_agent(
                _role_model("reserve"),
                analysis,
                mission_runtime.mission.target,
                project_dir,
                runtime.command_timeout,
                category_decision=mission_runtime.mission.category_decision,
                scope_registry=scope_registry,
                max_iters=_max_react_iters(
                    target_spec.kind, "reserve", complexity, len(mission_runtime.mission.plan_items),
                    thinking=model_ver,
                ),
                event_callback=mission_runtime.emit,
                offloader=mission_runtime.workspace,
                context_config=_role_context("reserve"),
                state=(
                    build_role_agent_state(mission_id, "reserve")
                    if use_v2_workspace else None
                ),
                artifact_root=ws_root,
                vision_model=vision_model,
                vision_roots=vision_roots,
                enable_gdb=dynamic_debug_needed,
                command_workdir=command_workdir,
                mission=mission_runtime.mission,
                store=mission_runtime.store,
                analysis_lock=analysis_lock,
                judge=_shell_judge,
            )

        _reused_reserve = (
            mission_runtime.experts.get("reserve") if _reuse_runtime else None
        )
        if _reused_reserve is not None:
            reserve = _reused_reserve
        else:
            reserve = LazyAgent(REVERSE_EXPERT, _load_reverse_agent)
        scope_auditor = LazyAgent(
            SCOPE_AUDITOR_EXPERT,
            lambda: create_scope_auditor_agent(model),
        )

        # 蓝队专家（标准/快速共用）：hunt 只读检索，detect 写规则 + YARA 自验。
        # 放在分支之前构造，两种模式都能派到；具体是否挂工具由各自调度器决定。
        _reused_hunt = (
            mission_runtime.experts.get("hunt") if _reuse_runtime else None
        )
        if _reused_hunt is not None:
            hunt = _reused_hunt
        else:
            hunt = LazyAgent(
                HUNT_EXPERT,
                lambda: create_hunt_agent(
                    _role_model("recon"),
                    workdir=str(command_workdir),
                    timeout=runtime.command_timeout,
                    scope_registry=scope_registry,
                    artifact_root=ws_root,
                    offloader=mission_runtime.workspace,
                    context_config=_role_context("recon"),
                    state=(
                        build_role_agent_state(mission_id, "hunt")
                        if use_v2_workspace else None
                    ),
                    workspace_root=str(ws_root) if ws_root else None,
                    judge=_shell_judge,
                    # 取证预算：此前未接公式、固定 12 轮，大目录取证做不完
                    max_iters=_forensic_iters(
                        "hunt", target_spec.kind, complexity,
                        len(mission_runtime.mission.plan_items), model_ver, mission_mode,
                    ),
                    # 范围校验目标必须是任务目标（此前传 workdir，Hunt 完全无法
                    # 对目标主机执行 ssh/scp 类取证命令）
                    target=execution_target,
                    # 应急响应需要登录目标主机做远程取证，只读白名单覆盖不到
                    read_only=mission_mode != "incident_response",
                ),
            )
        _reused_detect = (
            mission_runtime.experts.get("detect") if _reuse_runtime else None
        )
        if _reused_detect is not None:
            detect = _reused_detect
        else:
            detect = LazyAgent(
                DETECT_EXPERT,
                lambda: create_detect_agent(
                    _role_model("recon"),
                    workdir=str(command_workdir),
                    timeout=runtime.command_timeout,
                    scope_registry=scope_registry,
                    artifact_root=ws_root,
                    offloader=mission_runtime.workspace,
                    context_config=_role_context("recon"),
                    state=(
                        build_role_agent_state(mission_id, "detect")
                        if use_v2_workspace else None
                    ),
                    workspace_root=str(ws_root) if ws_root else None,
                    judge=_shell_judge,
                    max_iters=_forensic_iters(
                        "detect", target_spec.kind, complexity,
                        len(mission_runtime.mission.plan_items), model_ver, mission_mode,
                    ),
                ),
            )

        # 常驻容器挂载点 2/4 + 4/4：专家一次性挂齐。attack/reserve 在上方已
        # 构造，hunt/detect 紧随其后——这里统一登记，避免后面的赋值覆盖掉先挂
        # 的项。复用时这几个就是同一批对象，赋值幂等。
        # analysis 不是可派工角色，但被 Attack/Reserve 的内部工具持有；复用专家
        # 时必须一并复用，否则同一份 agent_state 会出现两个推理实例。
        mission_runtime.experts = {
            "attack": attack, "reserve": reserve,
            "hunt": hunt, "detect": detect,
            "analysis": analysis,
        }

        # ── 9. 主调度 Agent ──
        # standard：Orchestrator（完整工作流的唯一调度者）。
        # fast：快速模式指挥官（Captain）——单 Agent 持 spawn_expert 派工 +
        # 只读 shell，专家子 Agent 报告即结论（与 Orchestrator 互斥创建）。
        if run_mode == "fast":
            orchestrator = None

            def _as_lazy(agent):
                """统一 Captain 的 experts 契约为 LazyAgent（20261115 复盘）。

                triage/recon 映射的是急切构造的真实 Agent（create_artifact_triage_agent
                / create_network_recon_agent），而 Captain._run_expert 一律
                ``await lazy.get()``——附件任务上 Blade 派 triage/recon 必报
                ``'Agent' object has no attribute 'get'``：同步派遣裸异常喷回、
                后台派遣任务无声死亡（ready 永远为空 → 指挥官无限重派）。
                """
                if agent is None or isinstance(agent, LazyAgent):
                    return agent
                return LazyAgent(
                    getattr(agent, "name", "expert"),
                    lambda bound=agent: bound,
                )

            main_agent = create_fast_captain_agent(
                _role_model("orchestrator"),
                experts={
                    "attack": attack,
                    "reverse": reserve,
                    "triage": _as_lazy(artifact_recon) or _as_lazy(recon),
                    "recon": _as_lazy(network_recon) or _as_lazy(recon),
                    "analysis": analysis,
                    "hunt": hunt,
                    "detect": detect,
                },
                mission=mission_runtime.mission,
                store=mission_runtime.store,
                event_callback=mission_runtime.emit,
                target=execution_target,
                workdir=str(command_workdir),
                timeout=runtime.command_timeout,
                scope_registry=scope_registry,
                nss_context=nss_context,
                slab_context=slab_context,
                # 指挥官预算按目标类型/复杂度/思考档计算（原为硬编码 15）：
                # 一次回复里要反复 spawn_expert + check_experts，专家干得越久
                # 消耗越多轮，固定 15 轮在中等难度题上会被 max_iters 掐死。
                max_iters=_max_react_iters(
                    target_spec.kind, "captain", complexity, thinking=model_ver,
                ),
                offloader=mission_runtime.workspace,
                context_config=_role_context("orchestrator"),
                state=(
                    restored_agent_state
                    or (
                        build_role_agent_state(mission_id, "orchestrator")
                        if use_v2_workspace else None
                    )
                ),
                artifact_root=ws_root,
                user_id=user_id,
                judge=_shell_judge,
                # analysis 是单实例共享专家：Attack/Reserve 内部调用会拿这把锁，
                # 指挥官后台派工必须共用同一把，否则并发 reply。
                role_locks={"analysis": analysis_lock},
                # 快速模式同样执行验证闭环：收尾前重放专家报告里的 verify 块。
                verification_runner=(
                    lambda command: run_verification_command(
                        command, mission_runtime.mission.target,
                        registry=scope_registry, timeout=45)
                ),
            )
            main_agent_prefix = "[Captain] "
            dispatch_hint = "spawn_expert 派出合适专家，或 fast_complete_mission 收尾"
        else:
            orchestrator = create_orchestrator_agent(
                model=_role_model("orchestrator"),
                tier_scale=_role_tier_scale("orchestrator"),
                recon_agent=recon,
                attack_agent=attack,
                reserve_agent=reserve,
                mission=mission_runtime.mission,
                store=mission_runtime.store,
                event_callback=mission_runtime.emit,
                approval_callback=approval_broker.request,
                scope_registry=scope_registry,
                scope_auditor=scope_auditor,
                steering_state=steering,
                nss_context=nss_context,
                slab_context=slab_context,
                knowledge_context_provider=_ensure_knowledge_context,
                ensure_scope_approved=ensure_scope_approved,
                max_iters=20 if complexity == "simple" else 30,
                offloader=mission_runtime.workspace,
                context_config=_role_context("orchestrator"),
                state=(
                    restored_agent_state
                    or (
                        build_role_agent_state(mission_id, "orchestrator")
                        if use_v2_workspace else None
                    )
                ),
                network_recon_agent=network_recon,
                artifact_recon_agent=artifact_recon,
                category_change_callback=_on_category_changed,
                brain_agent=brain,
                # 蓝队辅助专家：标准模式经 dispatch_expert(role=hunt|detect) 派工
                extra_experts={"hunt": hunt, "detect": detect},
                verification_runner=(
                    lambda command: run_verification_command(
                        command, mission_runtime.mission.target, registry=scope_registry, timeout=45)
                ),
                workspace_root=str(ws_root) if use_v2_workspace else None,
                user_id=user_id,
        )
            main_agent = orchestrator
            main_agent_prefix = "[Orchestrator] "
            dispatch_hint = "dispatch_recon / dispatch_attack 等工具"
        # 结构化计划清单文本（Orchestrator 需要知道条目 id 才能用 UpdatePlan 等工具维护）
        plan_items_text = "\n".join(
            f"  {item['id']} [{item['phase']}] {item['content']}"
            for item in mission_runtime.mission.plan_items
        ) or "  （Brain 未登记结构化计划，可用 AddPlan 自行建立清单）"
        orch_context = ""
        if initial_context:
            # O9：前次上下文已全文注入 Brain 规划提示词（其消化结果进了计划），
            # Orchestrator 侧只保留指引，避免 4000 字符双重常驻注入。
            orch_context = (
                "\n\n## 前次任务上下文\n"
                "本任务是同一目标重跑：前次结论已由 Brain 吸收进当前计划"
                "（避开失败路径、复用已确认通道）；若前次已取得可利用通道"
                "（如已确认的 RCE/文件读取），应直接复用并精简命令。"
            )
            mission_runtime.mission.record("system", "context_injected", source="rerun")
        if mission_runtime.mission.knowledge_context.get("context"):
            print(
                "[RAG] 是否复用已有 Knowledge Context=是，"
                "是否进入 Context=是，注入到=Orchestrator"
            )
            mission_runtime.mission.record(
                "system", "rag_context_injected",
                consumer="Orchestrator", cache_hit=True,
            )
            mission_runtime.store.save(mission_runtime.mission)
        # ── Orchestrator 主循环（steering 由 dispatcher 层 + 此处兜底处理） ──
        mode_policy = {
            "ctf": "CTF 模式：题目附件/目标即固定授权范围，不得调用 request_scope_expansion，也不等待范围审批。",
            "incident_response": "应急响应模式：以本地证据、日志和镜像分析为主，不进行远程范围扩展。",
            "authorized_pentest": "授权渗透模式：按信息收集→漏洞分析→审批后最小化验证→后渗透评估（当前权限确认/提权路径验证/横向与数据可达性证明，仅证明可达不外带数据）→定级与修复建议的主线推进；网络侦察前必须确认任务书声明范围，新增目标必须先通过独立范围审批再调用 request_scope_expansion；收尾 success 判据=已验证漏洞与评估结论，不以获取 Flag 为唯一标准。",
            "hybrid_taskbook": "混合任务书模式：本地附件分析可先行；涉及任务书声明的网络目标须先通过独立范围审批，新增目标仍需再次审批；网络主线同样按渗透评估流程推进，收尾判据同授权渗透模式。",
            "mlps": "等保测评模式：以授权测评对象清单为边界执行只读基线核查（身份鉴别/访问控制/安全审计/入侵防范等测评单元），逐项判定符合程度；不修改被测系统配置，处置建议仅供整改参考；测绘发现自动登记资产台账（auto_scope_expand 开启时私网新主机自动入授权范围）；收尾判据=测评单元判定覆盖与明确测评结论。",
        }.get(mission_runtime.mission.mission_mode, "按当前任务声明范围执行，任何新增网络目标均不得默认视为已授权。")
        # 经验注入（记忆闭环）：fast 模式不走 Brain，此前完全无历史经验
        # 可参考；这里把脱敏经验提示并入首条指令（standard 由 Brain 注入）
        experience_hint = get_experience_hint()
        # 跨任务资产索引：同目标历史侦察摘要（Brain 侧已有，这里给 Orchestrator/Captain）
        prior_hint = _prior_recon_hint(runtime, user_id, mission_runtime.mission)
        if prior_hint:
            prior_hint = f"\n\n{prior_hint}"
            mission_runtime.mission.record(
                "system", "prior_recon_injected", consumer="orchestrator", source="asset_index",
            )
        if run_mode == "fast":
            if experience_hint:
                experience_hint = f"\n\n{experience_hint}\n（以上为脱敏历史经验，仅供方向参考，须以当前证据验证）"
            orch_content = (
                f"快速模式执行以下已授权任务。\n任务模式：{mission_runtime.mission.mission_mode}\n"
                f"目标：{mission_runtime.mission.target}\n目标要求：{mission_runtime.mission.goal}\n"
                f"模式约束：{mode_policy}\n"
                f"初始题型：{category_decision.primary}"
                f"（置信度 {category_decision.confidence:.0%}，仅供参考，可随时换专家）\n"
                f"分层决策上下文：\n"
                f"{json.dumps(mission_runtime.mission.context_layers(limit=6), ensure_ascii=False)}\n"
                "速度优先：立即 spawn_expert 派出对口专家解题；专家报告就是结论。"
                "拿到 flag 立即 fast_complete_mission 收尾（绑定了平台时优先 submit_flag）。"
                f"{experience_hint}{prior_hint}{orch_context}"
            )
        else:
            # O9 首轮注入瘦身：该消息常驻上下文、每轮模型调用重复 prefill。
            # plan 12000→6000（尾部是专家名册，Orchestrator 不需要全文）；
            # context_layers(8)→(4)（working 层明细可经 view_mission_state
            # 按需读，一次工具往返换 ~20k 常驻 token）。
            orch_content = (
                f"执行以下已授权任务。\n任务模式：{mission_runtime.mission.mission_mode}\n目标：{mission_runtime.mission.target}\n目标要求：{mission_runtime.mission.goal}\n"
                f"模式约束：{mode_policy}\n"
                f"声明范围：{json.dumps(mission_runtime.mission.declared_scope, ensure_ascii=False)}\n"
                f"有效范围：{json.dumps(mission_runtime.mission.authorized_scope, ensure_ascii=False)}\n\n"
                f"Brain 计划摘要：\n{mission_runtime.mission.plan[:6000]}\n\n"
                f"结构化计划清单（执行中用 UpdatePlan/AddPlan/DeletePlan/ListPlan 维护）：\n{plan_items_text}\n\n"
                f"分层决策上下文（精简视图，需要完整明细时调用 view_mission_state）：\n"
                f"{json.dumps(mission_runtime.mission.context_layers(limit=4), ensure_ascii=False)}\n"
                "首轮 Recon 与题型确认已经完成；只有存在明确证据缺口时才补充侦察，"
                "否则直接基于 Facts/Evidence 推进。对待验证判断先登记 Hypothesis 并在"
                "dispatch 时关联其 ID；遇到 Failed Path 按 resolution 执行 Retry/Fallback/停止路径。"
                "结束时必须调用 complete_mission（渗透模式：完成漏洞验证、后渗透评估与证据固化后，按已验证结论判定 success，不以获取 Flag 为唯一判据）。"
                f"{prior_hint}{orch_context}"
            )
        # 对话式续跑：操作员本轮新指令必须出现在第一条指令里——否则模型只看得到
        # 旧计划，会按原结论再收尾一次。steering 队列在正常流程中由主循环消费，
        # 这里做"首轮前置消费"。
        _turn_instruction = _next_steering_input()
        if _turn_instruction:
            orch_content += (
                "\n\n## 操作员本轮新指令（优先执行，可覆盖旧计划中的优先级）\n"
                f"{_turn_instruction}\n"
            )
        # 迁移护栏：prepare 结束时校验 runtime 与局部变量是否仍指向同一批对象。
        # 分叉说明某处赋了新对象，后续读写会落在不同实例上——记审计而非抛错，
        # 让问题可见但不制造新的故障点。mission/store/workspace 已全量改读
        # runtime，无局部变量可对（对 runtime 自比是同义反复），此处只剩
        # scope_registry 尚未迁移、仍有局部变量可比。
        from core.session_runner import verify_bindings as _verify_bindings

        _drift = _verify_bindings(
            mission_runtime,
            scope_registry=scope_registry,
        )
        if not all(_drift.values()):
            mission_runtime.mission.record(
                "system", "runtime_binding_drift",
                fields=[name for name, ok in _drift.items() if not ok],
            )

        # P5 熔断重试预算：Orchestrator 输出残缺 <tool_call>/空回答时重新注入
        malformed_retry_budget = 2
        stalled_nudge_budget = 2
        # O12：后台报告收取提示的重注入上限；耗尽后系统代收（防无界重开轮）
        pending_hint_budget = 3
        budget_downgraded = False   # Token 软预算降档只执行一次
        # P0-B 升级阶梯第二级：nudge 耗尽后的终局续跑轮（固定 1 次）。
        # 注入结构化任务状态摘要，给 Orchestrator 一轮全新迭代预算收口；
        # 再不收敛则由循环外的 finalize_as_failed 确定性兜底。
        final_continuation_budget = 1
        # Orchestrator 自身超迭代同样先补一轮（输出决策/complete_mission）再兜底
        max_iters_continuation_budget = 1
        # O5：nudge/终局/超迭代续跑轮的意图是"立即行动或收尾"，不是重新展开
        # 分析——临时把该轮迭代预算收紧为 8（正常 20/30），防止一次续跑再烧
        # 满整轮（最坏 5 次续跑 ≈ 150 迭代）。
        _CONTINUATION_CAP = 8
        cap_next_reply = False
        # T2 资产图驱动调度：资产台账水位（内存级，学 attack_fact_mark；
        # resume 归零 → 恢复首轮重注入一次全量台账，有界无害）
        _asset_mark = 0
        # T3 冷事实摘要：阈值/防抖与 inflight 防抖（叠加投影，facts 永不删改）
        _FACTS_COLD_THRESHOLD = 24
        _DIGEST_MIN_INTERVAL = 300.0
        _digest_state = {"last": 0.0, "inflight": False}

        async def _maintain_facts_digest() -> None:
            """把已冷却的事实条目压缩为持久化摘要（ARTEX 冷图压缩的移植）。

            叠加投影：facts 列表永不删改，digest 覆盖水位单调推进——
            resume/差量游标/审计链全部无损；失败 best-effort 不阻断主任务。
            """
            nonlocal _digest_state
            try:
                covered = max(
                    mission_runtime.mission.facts_digest_upto, len(mission_runtime.mission.facts) - 8,
                )
                segment = mission_runtime.mission.facts[mission_runtime.mission.facts_digest_upto:covered]
                if not segment:
                    return
                lines = "\n".join(
                    f"- {str(getattr(fact, 'content', fact))[:400]}"
                    for fact in segment
                )
                digest_prompt = (
                    "把以下渗透测试任务事实条目压缩为要点清单（保留主机、端口、"
                    "凭据、会话 ID、已验证结论与失败路径），不超过 600 字，"
                    "纯文本输出：\n" + lines
                )
                digest_model = create_model(
                    provider=provider, thinking_intensity="off",
                    temperature=0.2, config=runtime,
                )
                set_usage_context(
                    digest_model, user_id, session_id or mission_id,
                    "facts_digest",
                )
                result = await asyncio.wait_for(
                    digest_model([UserMsg(name="system", content=digest_prompt)]),
                    timeout=120,
                )
                text = str(
                    getattr(result, "get_text_content", lambda: "")() or "",
                ).strip() or "（摘要生成失败，条目原样保留）"
                mission_runtime.mission.facts_digest = (
                    (mission_runtime.mission.facts_digest + "\n" + text).strip()[:4000]
                )
                mission_runtime.mission.facts_digest_upto = covered
                mission_runtime.mission.record(
                    "system", "facts_cold_digest",
                    covered=covered, total=len(mission_runtime.mission.facts),
                )
                mission_runtime.store.save(mission_runtime.mission)
                print(
                    f"[系统] 冷事实摘要已更新：覆盖 {covered}/{len(mission_runtime.mission.facts)} 条"
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - 摘要失败不影响主任务
                mission_runtime.mission.record(
                    "system", "facts_digest_failed", error=str(exc)[:200],
                )
                mission_runtime.store.save(mission_runtime.mission)
                logger.warning("冷事实摘要失败（下轮重试）: %s", exc)
            finally:
                _digest_state["inflight"] = False

        while True:
            try:
                _orig_iters = getattr(
                    getattr(main_agent, "react_config", None), "max_iters", None,
                )
                _capped_now = (
                    cap_next_reply
                    and isinstance(_orig_iters, int)
                    and _orig_iters > _CONTINUATION_CAP
                )
                if _capped_now:
                    main_agent.react_config.max_iters = _CONTINUATION_CAP
                # T2 资产图驱动调度（ARTEX 移植）：台账水位增量注入下一轮
                # orch_content——追加式，不新增重开轮（与 O12/nudge 预算正交）。
                new_assets = mission_runtime.mission.assets[_asset_mark:]
                if new_assets:
                    _asset_mark = len(mission_runtime.mission.assets)
                    asset_lines = "\n".join(
                        f"- {item.host}" + (f":{item.port}" if item.port else "")
                        + (f"（{item.service}）" if item.service else "")
                        for item in new_assets[:15]
                    )
                    orch_content += (
                        f"\n\n[资产图更新] 自上轮以来新登记 {len(new_assets)} 项资产"
                        + ("（仅列前 15 项）" if len(new_assets) > 15 else "")
                        + "：\n" + asset_lines
                        + "\n多资产任务请按资产分桶推进：未覆盖的资产排入计划，"
                        "已覆盖的检查是否需要复查。"
                    )
                # T3 冷事实摘要触发：阈值 + 防抖 + inflight 三重门（后台执行，
                # 完成后下一轮 context_layers 自动携带 digest）
                if (
                    not _digest_state["inflight"]
                    and len(mission_runtime.mission.facts) - mission_runtime.mission.facts_digest_upto
                    >= _FACTS_COLD_THRESHOLD
                    and time.monotonic() - _digest_state["last"]
                    >= _DIGEST_MIN_INTERVAL
                ):
                    _digest_state["inflight"] = True
                    _digest_state["last"] = time.monotonic()
                    asyncio.create_task(_maintain_facts_digest())
                try:
                    final_result = await run_interruptible_agent_reply(
                        main_agent,
                        UserMsg(name="user", content=orch_content),
                        prefix=main_agent_prefix,
                        on_event=event_callback,
                    )
                finally:
                    if _capped_now:
                        main_agent.react_config.max_iters = _orig_iters
                cap_next_reply = False
                # Token 软预算：超限自动降思考档（一次性，软限制不硬停）
                if (
                    token_soft_budget > 0 and not budget_downgraded
                    and get_session_token_total(session_id or mission_id)
                    >= token_soft_budget
                ):
                    _changed = _downgrade_thinking_intensity(
                        [model, *role_models.values()])
                    if _changed:
                        budget_downgraded = True
                        _total = get_session_token_total(session_id or mission_id)
                        mission_runtime.mission.record("system", "thinking_intensity_downgraded", **{
                            "budget": token_soft_budget,
                            "total_tokens": _total,
                            "changes": _changed,
                        })
                        mission_runtime.store.save(mission_runtime.mission)
                        print(
                            f"[系统] ⚠ Token 软预算 {token_soft_budget} 已达上限"
                            f"（累计 {_total}），思考强度降档继续："
                            + "；".join(_changed), flush=True,
                        )
                        if event_callback:
                            event_callback("message", {
                                "agent": "system",
                                "content": (
                                    f"Token 软预算 {token_soft_budget} 已达上限"
                                    f"（累计 {_total}），思考强度已自动降档继续执行"),
                            })
                # AgentScope 可能以 INTERRUPTED 正常返回（取消被并发工具路径
                # 吞掉时），还原为 CancelledError 走统一清理与 cancelled 终态。
                if (
                    getattr(final_result, "finished_reason", None)
                    == ReplyFinishedReason.INTERRUPTED
                ):
                    raise asyncio.CancelledError()
                # P5：残缺工具调用/空回答熔断——模型输出未闭合 <tool_call> 标签
                # 或整段为空时，AgentScope 会当作文本直接结束，导致任务无进展。
                # 498e11b4 复盘追加：嵌在叙述中的完整 <tool_call>/<function=Read>
                # 文本同样不会被执行（框架只解析原生工具调用通道），必须一并
                # 纠错，否则伪调用文本留在上下文中跨轮污染、诱发更多文本化调用。
                txt = final_result.get_text_content() or ""
                stripped = txt.strip()
                textual_tool_call = bool(_TEXTUAL_TOOL_CALL_RE.search(stripped))
                if (
                    malformed_retry_budget > 0
                    and (
                        not stripped
                        or stripped == "<tool_call>"
                        or stripped == "<tool_call></tool_call>"
                        or stripped.startswith("<tool_call>") and stripped.endswith("</tool_call>") and len(stripped) < 40
                        or textual_tool_call
                    )
                ):
                    malformed_retry_budget -= 1
                    if textual_tool_call and stripped:
                        orch_content = (
                            "[系统纠错] 检测到你把工具调用写成了正文文本"
                            "（<tool_call> / <function=…> 标签）。该格式不会被执行，"
                            "本轮没有任何工具被调用。请改用原生工具调用通道重发：\n"
                            f"- 任务调度：直接调用 {dispatch_hint}；\n"
                            "- 读取被截断的工具结果文件：调用 workspace_read"
                            "（path 填提示中给出的工作区相对路径，如 "
                            "sessions/<角色>/tool_result-*.txt）；\n"
                            "- 检索证据原文：调用 view_evidence。\n"
                            "禁止再以正文文本输出任何工具调用标签。"
                        )
                    else:
                        orch_content = (
                            "你上一条回复只输出了残缺的 <tool_call> 标签，未实际调用工具。"
                            f"请直接调用工具推进任务（{dispatch_hint}），"
                            "或立即收尾任务。"
                        )
                    continue
                # Agent 正常结束时，若用户在回复末尾追加了情报，也无需等待
                # 下一次工具调用，立即开启新一轮 Orchestrator 回复。
                pending = _next_steering_input()
                if pending:
                    orch_content = (
                        f"[用户中途指令] {pending}\n\n"
                        "请立即确认已收到该新情报，并基于已有证据调整行动方向。"
                        "无需重复已完成的侦察步骤。"
                    )
                    continue
                # 后台专家报告就绪 → 注入收取提示重开一轮。
                # fast（Captain）与 standard（Orchestrator P5 后台派遣）共用：
                # _fast_pending_report_hint 经 agent._lingshu_bg 属性通用读取。
                # O12：提示重注入设预算上限——这是唯一无界的重开轮路径（模型
                # 若反复纯文本结束而不调 check_experts，会无限重启 reply）。
                # 耗尽后由系统直接代收：把 ready 报告作为用户消息注入。
                report_hint = _fast_pending_report_hint(main_agent)
                if report_hint:
                    if pending_hint_budget > 0:
                        pending_hint_budget -= 1
                        orch_content = report_hint
                        continue
                    bg = getattr(main_agent, "_lingshu_bg", None)
                    ready = list((bg or {}).get("ready") or [])
                    if ready:
                        bg["ready"] = []
                        mission_runtime.mission.record("system", "pending_reports_force_collected",
                                       count=len(ready))
                        mission_runtime.store.save(mission_runtime.mission)
                        chunks = "\n\n".join(
                            f"===== [{item.get('role')}] {item.get('objective')} =====\n"
                            + str(item.get("report", ""))[:1400]
                            for item in ready
                        )
                        orch_content = (
                            "[系统代收] 以下后台专家报告已就绪并自动收取"
                            "（收取提示多次未被执行）。请基于报告结论推进任务"
                            "或立即收尾：\n\n" + chunks
                        )
                        continue
                # P5b：未到终态的纯文本收尾 → 若仍有可推进的工作
                # （已批准攻击 / 存在 in_progress 计划项），
                # 注入一次推进提示而不是直接退出主循环。
                # O11：纯 pending 残留不再触发——complete_mission 本就会把
                # pending 项合法置 skipped，带着 pending 如实收尾是合法路径。
                if (
                    stalled_nudge_budget > 0
                    and mission_runtime.mission.phase not in {Phase.COMPLETED, Phase.FAILED}
                    and (
                        mission_runtime.mission.exploitation_approved
                        or any(
                            item.get("status") == "in_progress"
                            for item in mission_runtime.mission.plan_items
                        )
                    )
                ):
                    stalled_nudge_budget -= 1
                    cap_next_reply = True
                    mission_runtime.mission.record(
                        "system",
                        "orchestrator_stalled_nudge",
                        remaining_budget=stalled_nudge_budget,
                    )
                    mission_runtime.store.save(mission_runtime.mission)
                    approved_hint = (
                        (
                            "利用已获批准（exploitation_approved=True），"
                            f"已选定方案：{(mission_runtime.mission.approved_attack_plan or {}).get('selected', {}).get('title', '')}。"
                            "请立即执行该方案。"
                            if run_mode == "fast"
                            else "人工批准已生效（exploitation_approved=True），"
                            f"已选定方案：{(mission_runtime.mission.approved_attack_plan or {}).get('selected', {}).get('title', '')}。"
                            "请立即调用 dispatch_attack 执行该方案。"
                        )
                        if mission_runtime.mission.exploitation_approved
                        else "当前仍存在未完成的工作。"
                    )
                    orch_content = (
                        "[系统提醒] 你上一条回复以普通文本结束，但任务尚未完成、"
                        "也没有收尾。\n"
                        f"{approved_hint}\n"
                        f"你现在必须调用工具继续推进（{dispatch_hint}）；"
                        "只有当任务确实无法继续时才允许如实收尾——"
                        "剩余 pending 计划项可交由 complete_mission 自动置为"
                        " skipped 后如实收尾，无需强行补完。"
                        "禁止再次以纯文本结束回合。"
                    )
                    continue
                # P0-B 第二级：nudge 预算耗尽但仍有可推进工作 → 终局续跑轮。
                # 注入结构化状态摘要（未决计划项/最近尝试/失败路径），给一轮
                # 全新迭代预算；这是停摆与强制收敛之间最后的软性挽救。
                if (
                    final_continuation_budget > 0
                    and mission_runtime.mission.phase not in {Phase.COMPLETED, Phase.FAILED}
                    and (
                        mission_runtime.mission.exploitation_approved
                        or any(
                            item.get("status") == "in_progress"
                            for item in mission_runtime.mission.plan_items
                        )
                    )
                ):
                    final_continuation_budget -= 1
                    cap_next_reply = True
                    unresolved = [
                        f"{item.get('id')}({item.get('status')}): {str(item.get('content') or '')[:80]}"
                        for item in mission_runtime.mission.plan_items
                        if item.get("status") in {"pending", "in_progress"}
                    ]
                    recent_attempts = [
                        f"{a.id}/{a.action_type}={a.status}/gain={getattr(a, 'information_gain', '?')}"
                        for a in mission_runtime.mission.attempts[-3:]
                    ]
                    rejected = sum(
                        1 for fp in mission_runtime.mission.failed_paths
                        if getattr(fp, "failure_type", "") == "method"
                    )
                    mission_runtime.mission.record(
                        "system",
                        "orchestrator_final_continuation",
                        unresolved_plan_items=[u.split(":", 1)[0] for u in unresolved],
                    )
                    mission_runtime.store.save(mission_runtime.mission)
                    orch_content = (
                        "[系统·终局续跑] 这是你最后一批推理轮次（nudge 预算已耗尽）。"
                        "当前任务状态摘要：\n"
                        f"- 阶段：{mission_runtime.mission.phase.value}\n"
                        f"- 未决计划项：{'；'.join(unresolved) or '无'}\n"
                        f"- 最近尝试：{'；'.join(recent_attempts) or '无'}\n"
                        f"- 已累计失败路径：{len(mission_runtime.mission.failed_paths)} 条（方法性失败 {rejected} 条）\n"
                        "基于以上状态立即行动，二选一，禁止纯文本结束：\n"
                        f"1) 调用工具推进最优先的工作（{dispatch_hint}，禁止重复已失败路径）；\n"
                        "2) 任务确实无法继续时如实收尾。\n"
                        "本轮之后若仍未到终态，系统将强制把任务收敛为失败。"
                    )
                    continue
                break
            except AgentMaxIterationsError as exc:
                # P0-B 阶梯：主调度 Agent 自身超迭代先补一轮全新迭代预算
                # （只要求输出决策或收尾）；再超才确定性收敛 FAILED。
                if (
                    max_iters_continuation_budget > 0
                    and mission_runtime.mission.phase not in {Phase.COMPLETED, Phase.FAILED}
                ):
                    max_iters_continuation_budget -= 1
                    mission_runtime.mission.record(
                        "system",
                        "orchestrator_max_iters_continuation",
                        error=str(exc),
                    )
                    mission_runtime.store.save(mission_runtime.mission)
                    cap_next_reply = True
                    orch_content = (
                        f"[系统] 你已达到最大推理迭代次数（{exc}），本轮补发最后一批"
                        "推理轮次。禁止重复调用工具循环；立即基于已有证据二选一：\n"
                        "1) 立即如实收尾（成功/失败与总结）；\n"
                        f"2) 仅当存在明确的单一关键动作时调用一次工具（{dispatch_hint}），"
                        "随后必须收尾。\n"
                        "本轮之后若仍未到终态，系统将强制把任务收敛为失败。"
                    )
                    continue
                mission_runtime.mission.record("system", "orchestrator_max_iters_exceeded", error=str(exc))
                if mission_runtime.mission.phase not in {Phase.COMPLETED, Phase.FAILED}:
                    # 收割等待（20261115 复盘）：fast 模式下指挥官死于 max_iters
                    # 时，后台专家可能仍在工作（失败会话里 Victor 仅干了 1 分
                    # 51 秒即被 mission_end 连人带任务杀掉）。有后台任务在跑时
                    # 有界等待至多 180s 并代收报告，专家工作成果不白费。
                    if run_mode == "fast":
                        bg = getattr(main_agent, "_lingshu_bg", None)
                        if bg and (bg.get("running") or bg.get("ready")):
                            running_tasks = [
                                info["task"] for info in bg.get("running", {}).values()
                                if not info["task"].done()
                            ]
                            if running_tasks:
                                try:
                                    await asyncio.wait(
                                        running_tasks, timeout=180,
                                        return_when=asyncio.FIRST_COMPLETED,
                                    )
                                except (RuntimeError, asyncio.TimeoutError):
                                    pass
                            if bg.get("ready"):
                                collected = list(bg["ready"])
                                bg["ready"] = []
                                mission_runtime.mission.record(
                                    "system", "background_reports_harvested",
                                    count=len(collected),
                                )
                                for item in collected:
                                    event_callback(
                                        "message",
                                        content=(
                                            f"[收割] [{item.get('role')}] "
                                            f"{item.get('objective')}\n"
                                            + str(item.get("report", ""))[:1400]
                                        ),
                                        agent="system",
                                    )
                                mission_runtime.store.save(mission_runtime.mission)
                                print(
                                    f"[系统] 已收割 {len(collected)} 份后台专家报告"
                                    "（指挥官超迭代死亡，成果保留进会话记录）"
                                )
                    mission_runtime.mission.finalize_as_failed(
                        f"Orchestrator 在 {mission_runtime.mission.phase.value} 阶段达到最大迭代次数，"
                        f"未能完成任务。原因：{exc}"
                    )
                    mission_runtime.store.save(mission_runtime.mission)
                    push_plan_update(mission_runtime.mission, event_callback)
                print(f"[系统] Orchestrator 超迭代，任务已收敛为失败：{exc}")
                final_result = None
                break
            except asyncio.CancelledError:
                # 区分三种中断来源：
                #  1) 用户中途指令（steering，pending 未消费）→ 注入后重启 reply
                #  2) steering 已被 dispatch_* 工具快速路径消费但 Orchestrator
                #     自身 reply 仍被打断 → 仅恢复，继续推进
                #  3) 真正的停止请求 → re-raise 让外层 finally 处理清理
                if steering.get("cancel_requested"):
                    # 取消也要留下确定性终态：否则磁盘停在 success=None +
                    # 工作阶段，与 UI 的 cancelled 不一致（6962 会话即此形态）
                    try:
                        mission_runtime.mission.finalize_as_cancelled(
                            "操作员取消任务",
                        )
                        mission_runtime.store.save(mission_runtime.mission)
                    except Exception:  # noqa: BLE001 - 收敛失败不掩盖取消
                        logger.debug("取消态收敛失败", exc_info=True)
                    raise
                pending = _next_steering_input()
                if pending:
                    # 兜底注入：dispatch 工具未消费（Orchestrator 不在工具内），
                    # 主循环直接把指令作为新一轮输入。
                    orch_content = (
                        f"[用户中途指令] {pending}\n\n"
                        f"请立即确认已收到该新情报，并基于已有侦察证据调整行动方向。"
                        f"无需重复已完成的侦察步骤。"
                    )
                    continue
                if steering.get("processed"):
                    # 指令已被 dispatch 工具消费并注入，仅恢复主调度 Agent 执行。
                    orch_content = (
                        f"继续执行当前任务，基于已有证据推进，"
                        f"结束前必须收尾任务。"
                    )
                    continue
                raise
        if final_result is not None:
            print(f"\n[系统] Orchestrator 最终响应:\n{final_result.get_text_content() or '未返回文本结果'}\n")

        # ── 10. 结果收尾 ──
        # 检查任务是否到达终态（COMPLETED / FAILED）：
        # 升级阶梯（nudge ×2 → 终局续跑 ×1）全部耗尽后仍未收敛时，
        # 确定性兜底收敛为 FAILED——未竟计划项置终态、生成最终标题，
        # 杜绝 c5ca9b2b 式的"悬空 analysis 阶段 + success=None"无声搁浅。
        if mission_runtime.mission.phase not in {Phase.COMPLETED, Phase.FAILED}:
            pending_items = [
                item.get("id")
                for item in mission_runtime.mission.plan_items
                if item.get("status") in {"in_progress", "pending"}
            ]
            mission_runtime.mission.record(
                "system",
                "orchestrator_stopped_without_terminal_state",
                unresolved_plan_items=pending_items,
            )
            mission_runtime.store.save(mission_runtime.mission)
            mission_runtime.mission.finalize_as_failed(
                f"Orchestrator 在 {mission_runtime.mission.phase.value} 阶段停止且未调用 "
                "complete_mission（含终局续跑轮），系统已强制收敛为失败；"
                "可结合审计链与工具产物恢复现场。"
            )
            mission_runtime.store.save(mission_runtime.mission)
            push_plan_update(mission_runtime.mission, event_callback)
            mission_runtime.mission.title = build_final_mission_title(mission_runtime.mission)
            mission_runtime.mission.record("system", "session_title_finalized", title=mission_runtime.mission.title)
            mission_runtime.store.save(mission_runtime.mission)
            if event_callback is not None:
                event_callback("session_title", title=mission_runtime.mission.title, agent="system")
            print(
                f"[系统] 本轮在 {mission_runtime.mission.phase.value} 阶段停止且无显式收尾，"
                "任务已强制收敛为失败（审计事件 mission_force_failed）。"
            )
        else:
            mission_runtime.mission.title = build_final_mission_title(mission_runtime.mission)
            mission_runtime.mission.record("system", "session_title_finalized", title=mission_runtime.mission.title)
            mission_runtime.store.save(mission_runtime.mission)
            if event_callback is not None:
                event_callback("session_title", title=mission_runtime.mission.title, agent="system")
            print(f"[系统] 任务结束: success={mission_runtime.mission.success}, flag={mission_runtime.mission.flag or '未发现'}")
            if mission_runtime.mission.flag and event_callback:
                event_callback("flag_found", flag=mission_runtime.mission.flag)
        _push_target_info()
        # ── 记忆闭环：任务归档卡片即时回流 RAG（best-effort，不阻塞收尾）──
        # 归档目录只在服务启动/手动 API 时 sync，任务结束的教训卡片此前要等
        # 下一次任务启动才被索引；这里补上即时索引。
        try:
            if rag_service.available:
                await rag_service.sync()
        except Exception as sync_exc:  # noqa: BLE001
            print(f"[RAG] 任务后同步失败（忽略）: {sync_exc}", flush=True)
        # ── 11. Summary Agent 总结与 PDF 报告（终态固化后、返回前）──
        # 报告阶段刻意放在任务终态固化之后：总结 Agent 失败/中断不得改变
        # 主任务结论（成功/失败已由 Orchestrator 确定并持久化）。失败路径
        # （模型护栏异常/未预期异常）同样先出报告再报失败，见 _finalize_summary_report。
        await _finalize_summary_report(
            mission_runtime.mission,
            provider=provider,
            model_ver=model_ver,
            model_name=model_name,
            messages=_runtime_messages,
            event_callback=event_callback,
            reports_dir=_SUMMARY_REPORTS_DIR,
            report_key=mission_runtime.mission.session_id or mission_id,
            offloader=mission_runtime.workspace,
            agent_tasks=active_agent_tasks,
            store=mission_runtime.store,
            user_id=user_id,
            fast_summary=bool(fast_summary or run_mode != "fast"),
        )
        _flush_judge_decisions(mission_runtime.mission, _shell_judge)
        clear_session_token_total(session_id or mission_id)
        return mission_runtime.mission

    except (ToolJSONValidationError, QwenModelUnavailableError) as exc:
        # 严格工具 JSON 二次失败或 Qwen 无可用模型都采用确定性安全收尾；
        # 不执行损坏工具参数，也不让任务停留在 running。
        mission_runtime.mission.success = False
        mission_runtime.mission.summary = str(exc)
        mission_runtime.mission.record("system", "model_guard_safe_shutdown", error=str(exc))
        if mission_runtime.mission.phase not in {Phase.COMPLETED, Phase.FAILED, Phase.CANCELLED}:
            mission_runtime.mission.transition(Phase.FAILED, str(exc))
        for item in mission_runtime.mission.plan_items:
            if item.get("status") == "in_progress":
                item["status"] = "failed"
            elif item.get("status") == "pending":
                item["status"] = "skipped"
        mission_runtime.store.save(mission_runtime.mission)
        push_plan_update(mission_runtime.mission, event_callback)
        # 失败也必须先出 summary 报告，之后才向外部报失败（task_error / 返回）。
        # 注意：mission.summary 先置为 str(exc)；若报告成功生成会被报告正文覆盖，
        # 失败原因仍确定性保留在审计链 events（model_guard_safe_shutdown）与
        # task_error 事件中；若报告降级/中断，mission.summary 则保留 str(exc)。
        await _finalize_summary_report(
            mission_runtime.mission,
            provider=provider,
            model_ver=model_ver,
            model_name=model_name,
            messages=_runtime_messages,
            event_callback=event_callback,
            reports_dir=_SUMMARY_REPORTS_DIR,
            report_key=mission_runtime.mission.session_id or mission_id,
            offloader=mission_runtime.workspace,
            agent_tasks=active_agent_tasks,
            store=mission_runtime.store,
            user_id=user_id,
            fast_summary=bool(fast_summary or run_mode != "fast"),
        )
        if event_callback is not None:
            event_callback("task_error", error=str(exc), agent="system")
        _flush_judge_decisions(mission_runtime.mission, _shell_judge)
        return mission_runtime.mission

    except Exception:  # noqa: BLE001 - 未预期异常统一先出报告再向上抛出
        # 其他未预期异常：同样先尽力生成 summary 报告，之后才向上抛出失败。
        # helper 内部已兜底（CancelledError 终态保护 + Exception 降级记录），
        # 这里再加一层保险，保证原异常不被 summary 故障掩盖。
        try:
            await _finalize_summary_report(
                mission_runtime.mission,
                provider=provider,
                model_ver=model_ver,
                model_name=model_name,
                messages=_runtime_messages,
                event_callback=event_callback,
                reports_dir=_SUMMARY_REPORTS_DIR,
                report_key=mission_runtime.mission.session_id or mission_id,
                offloader=mission_runtime.workspace,
                agent_tasks=active_agent_tasks,
                store=mission_runtime.store,
                user_id=user_id,
                fast_summary=bool(fast_summary or run_mode != "fast"),
            )
        except Exception as summary_exc:  # noqa: BLE001 - 兜底报告绝不允许掩盖原异常
            logger.exception("失败路径 summary 兜底调用异常: %s", summary_exc)
        raise

    finally:
        # 终态后追问（QA）：保存主调度智能体的对话状态快照，供复盘问答
        # 恢复上下文；失败走素材简报兜底，不阻断收尾。
        try:
            _save_agent_state_snapshot(
                ws_root,
                "captain" if run_mode == "fast" else "orchestrator",
                main_agent,
            )
        except Exception:  # noqa: BLE001
            pass
        # AgentScope 官方方式：取消直接承载 reply_stream 的 task。
        await cancel_agent_tasks(active_agent_tasks)
        # 释放策略分两段：keep_runtime=True（常驻会话的回合之间）只做"每回合
        # 必做"的清理——取消 task、复位上下文绑定、终止进程组；专家 MCP/IDA
        # 句柄与工作区留给 SessionRunner.recycle 统一释放，否则下一回合拿到
        # 的是已关闭的句柄。默认 False 时与历史行为完全一致。
        if not keep_runtime:
            await close_attack_agent(attack)
            await close_reverse_agent(reserve)
        reset_agent_tasks(agent_tasks_token)
        if expert_roster_token is not None:
            reset_expert_roster(expert_roster_token)
        if tool_json_token is not None:
            reset_tool_json_failure_handler(tool_json_token)
        if action_lifecycle_token is not None:
            reset_action_lifecycle_handler(action_lifecycle_token)
        # 停止本任务启动的所有命令及后台子进程，避免取消后继续运行。
        await process_tracker.terminate_all()
        reset_process_tracker(process_tracker_token)
        # v0.3.0：任务结束关闭本会话 Workspace（释放 MCP 与对象；磁盘
        # 数据保留，供 resume 或审计使用）。常驻复用时不关，交由 recycle。
        if not keep_runtime:
            try:
                await ws_service.unpin(user_id, mission_id)
                await ws_service.close_one(user_id, mission_id)
            except Exception:  # noqa: BLE001
                pass
        # 确保输入队列消费者在任务结束（无论正常/异常）后都被清理
        if consumer_task is not None and not consumer_task.done():
            consumer_task.cancel()
            try:
                await consumer_task
            except asyncio.CancelledError:
                pass


async def release_mission_runtime(runtime: MissionRuntime) -> None:
    """释放一个不再复用的常驻容器（SessionRunner.recycle 之后调用）。

    与 run_mission 的 finally 保持同一套释放动作：关闭 Attack/Reserve 持有的
    AntSword/IDA/GDB MCP 会话。工作区由调用方按 (user_id, session_id) 释放——
    runtime 本身不记这两个字段。释放后清空专家/模型引用，误用会立刻报错，
    而不是拿着已关闭的句柄静默失败。
    """
    experts = getattr(runtime, "experts", None) or {}
    await close_attack_agent(experts.get("attack"))
    await close_reverse_agent(experts.get("reserve"))
    experts.clear()
    models = getattr(runtime, "models", None)
    if models is not None:
        models.clear()
    runtime.workspace = None


def build_parser() -> argparse.ArgumentParser:
    """构建命令行参数解析器。

    支持参数:
      --target / -t   授权目标（必填）: IP / IP:端口 / 主机名 / 文件路径
      --goal / -g     任务目标描述；缺省时按任务模式自动推导
                      （standard 渗透=评估目标，ctf/fast=获取 Flag）
      --provider / -p 模型提供商标识，支持 Superadmin 注册的 Provider
      --model / -m    思考级别；Zhipu 默认 Max，其它 Provider 默认 Min
      --qwen-tool-mode Qwen 工具协议: simple(兼容) 或 standard(批量嵌套)
    """
    parser = argparse.ArgumentParser(
        description="灵枢 — AgentScope 2.x 多智能体授权安全测试系统",
    )
    parser.add_argument(
        "--target", "-t", required=True,
        help="单个授权 IP / IP:端口 / 主机名 / 文件路径(.zip/.tar.gz/.pcapng等)",
    )
    parser.add_argument(
        "--goal", "-g", default="",
        help="任务目标（缺省时按任务模式自动推导：standard 渗透=评估目标，ctf/fast=获取 Flag）",
    )
    parser.add_argument(
        "--provider", "-p",
        default="deepseek",
        help="模型提供商标识（deepseek、qwen 或 Superadmin 注册的自定义 Provider）",
    )
    parser.add_argument(
        "--model", "-m",
        default=None,
        choices=["Low", "Min", "Max"],
        help="思考级别：Low/Min/Max；Zhipu 默认 Max，其它 Provider 默认 Min",
    )
    parser.add_argument(
        "--qwen-tool-mode",
        choices=["simple", "standard"],
        default=None,
        help="Qwen 工具调用难度：simple=扁平兼容模式，standard=批量嵌套模式；默认读 QWEN_TOOL_CALL_MODE",
    )
    parser.add_argument(
        "--mode",
        choices=["standard", "fast"],
        default="standard",
        help="运行模式：standard=完整渗透工作流（默认）；fast=快速模式（单指挥官调度专家子 Agent，主打夺旗速度）",
    )
    parser.add_argument(
        "--no-fast-summary",
        action="store_true",
        help="fast 模式收尾跳过 Summary 报告生成（省 token，挂机批跑推荐）",
    )
    parser.add_argument(
        "--mission-mode",
        choices=["ctf", "incident_response", "authorized_pentest", "hybrid_taskbook",
                 "mlps"],
        default=None,
        help="任务模式：显式指定后跳过 goal 文本推断（不指定则按目标/任务书自动判定）",
    )
    parser.add_argument(
        "--auto-scope-expand",
        action="store_true",
        help="测绘发现的私网新主机自动加入授权范围（仅 mlps/渗透系模式；公网永不自动）",
    )
    parser.add_argument(
        "--ssh-user",
        default="",
        help="应急响应远程处置：目标主机 SSH 用户名（主机锚定 --target；"
             "密码从环境变量 LINGSHU_TARGET_SSH_PASSWORD 读取，避免出现在进程列表）",
    )
    parser.add_argument(
        "--ssh-port",
        type=int,
        default=0,
        help="应急响应远程处置：目标 SSH 端口（默认 22）",
    )
    parser.add_argument(
        "--ssh-key",
        default="",
        help="应急响应远程处置：目标 SSH 私钥路径（未提供密码时使用）",
    )
    parser.add_argument(
        "--token-budget",
        type=int,
        default=0,
        help="Token 软预算：会话累计超过即自动降思考档继续执行（0=不限，默认读 LINGSHU_TOKEN_SOFT_BUDGET）",
    )
    return parser


def main() -> None:
    """CLI 入口：解析参数 → 运行异步任务。

    使用 asyncio.run 启动事件循环驱动整个多智能体流程；
    配置类错误（ValueError/RuntimeError）会被包装成 SystemExit 以非零码退出。
    """
    args = build_parser().parse_args()
    # 应急响应远程处置凭据：密码只从环境变量读取，不放进命令行（避免 ps 泄露）
    target_auth = None
    if str(args.ssh_user or "").strip():
        target_auth = {"user": str(args.ssh_user).strip()}
        password = os.getenv("LINGSHU_TARGET_SSH_PASSWORD", "")
        if password:
            target_auth["password"] = password
        if args.ssh_port:
            target_auth["port"] = int(args.ssh_port)
        if str(args.ssh_key or "").strip():
            target_auth["key_path"] = str(args.ssh_key).strip()
    try:
        asyncio.run(
            run_mission(
                args.target, args.goal, args.model, args.provider,
                qwen_tool_call_mode=args.qwen_tool_mode,
                run_mode=args.mode,
                fast_summary=not args.no_fast_summary,
                token_soft_budget=args.token_budget,
                mission_mode=args.mission_mode or "",
                auto_scope_expand=args.auto_scope_expand,
                target_auth=target_auth,
            ),
        )
    except (ValueError, RuntimeError) as exc:
        raise SystemExit(f"[配置错误] {exc}") from exc


if __name__ == "__main__":
    main()
