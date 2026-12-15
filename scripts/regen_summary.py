#!/usr/bin/env python3
"""重新生成指定会话的 Summary 报告（不重跑任务）。

用法：
    python scripts/regen_summary.py <session_id> [--provider zhipu] [--model glm-4.6]

为什么需要它：Summary 的输入裁剪逻辑（_summary_mission_context）改动后，
已完成的会话不会自动重算报告。本脚本从 MissionState 快照恢复任务，
用当前代码重新调用 Summary 并渲染 PDF。

⚠ 只重算报告本身，不改变任务的 phase/success/findings 等状态。
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

# 项目根加入 sys.path（脚本可从任意目录运行）
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.TaskState import MissionStore  # noqa: E402


def _load_session_messages(session_id: str) -> list[dict]:
    """从 session_store 读取会话消息（Summary 的 transcript 来源）。

    Summary 需要的是「按时间排序的会话记录」。session_messages 表里
    存的就是这些（role/content/... ），直接读出来即可。
    """
    try:
        from core import session_store

        messages = session_store.get_messages(session_id)
        if messages:
            return messages
    except Exception as exc:  # noqa: BLE001 - 读不到就退化为空
        print(f"[warn] 读取会话消息失败：{exc}", file=sys.stderr)
    return []


def _messages_from_events(mission) -> list[dict]:
    """兜底：从审计事件重建简化会话记录。

    session_store 里没有消息时（如 CLI 任务），用审计链的
    action_started/action_finished 拼出可读的工具调用序列。
    """
    messages: list[dict] = []
    for event in mission.events or []:
        action = str(event.action or "")
        if action not in {"action_started", "action_finished",
                          "evidence_added", "finding_added",
                          "phase_transition", "brain_consulted"}:
            continue
        details = event.details or {}
        if action == "action_started":
            content = f"[工具调用] {details.get('tool', '')}"
        elif action == "action_finished":
            content = (
                f"[工具结果] {details.get('action_id', '')} "
                f"status={details.get('status', '')} "
                f"valid={details.get('result_valid', '')}"
            )
        elif action == "evidence_added":
            content = (
                f"[证据] {details.get('source', '')}/"
                f"{details.get('kind', '')} id={details.get('evidence_id', '')}"
            )
        elif action == "finding_added":
            content = f"[发现] {details.get('source', '')}"
        elif action == "brain_consulted":
            content = f"[Brain 咨询] {str(details.get('trigger', ''))[:200]}"
        else:
            content = f"[阶段] {details.get('previous', '')} → {details.get('current', '')}"
        messages.append({
            "role": "assistant" if event.actor != "operator" else "user",
            "content": content,
            "created_at": event.timestamp,
        })
    return messages


async def main() -> int:
    parser = argparse.ArgumentParser(description="重新生成会话 Summary 报告")
    parser.add_argument("session_id", help="会话 ID（如 031e4822b4944e86）")
    parser.add_argument("--provider", default="", help="模型供应商（默认读会话记录）")
    parser.add_argument("--model", default="", help="模型名（默认读会话记录）")
    parser.add_argument(
        "--user-id", type=int, default=0,
        help="用户 ID（LLM 供应商按 owner_id 分池；0=平台池，"
             "私有池需传对应 owner_id）",
    )
    parser.add_argument(
        "--sessions-dir", default=str(ROOT / ".TaskMemory" / "sessions"),
        help="MissionState 快照目录",
    )
    parser.add_argument(
        "--reports-dir", default=str(ROOT / ".Reports"),
        help="PDF 输出目录",
    )
    args = parser.parse_args()

    session_id = args.session_id
    store = MissionStore(Path(args.sessions_dir) / f"{session_id}.json")
    if not store.path.is_file():
        print(f"[error] 找不到任务快照：{store.path}", file=sys.stderr)
        return 1

    mission = store.load()
    print(f"[info] 已加载会话 {session_id}（phase={mission.phase}）")

    # 模型选择：命令行 > 会话记录 > 默认
    provider = args.provider
    model_name = args.model or None
    if not provider:
        try:
            from core import session_store

            session = session_store.get_session(session_id)
            if session:
                provider = str(session.get("provider") or "")
                model_name = model_name or session.get("model") or None
        except Exception as exc:  # noqa: BLE001
            print(f"[warn] 读取会话模型配置失败：{exc}", file=sys.stderr)
    provider = provider or "zhipu"
    print(f"[info] 使用模型：{provider}/{model_name or '(默认)'}")

    messages = _load_session_messages(session_id)
    if not messages:
        print("[warn] session_store 无消息，从审计事件重建", file=sys.stderr)
        messages = _messages_from_events(mission)
    print(f"[info] 会话记录 {len(messages)} 条")

    # 展示裁剪效果（这是本次修复的核心）
    from main import _summary_mission_context

    raw_size = len(json.dumps(mission.to_dict(), ensure_ascii=False))
    ctx_size = len(json.dumps(_summary_mission_context(mission), ensure_ascii=False))
    print(
        f"[info] 状态裁剪：{raw_size:,} → {ctx_size:,} 字符"
        f"（{ctx_size / raw_size * 100:.1f}%）"
    )

    from main import run_summary_report

    reports_dir = Path(args.reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)

    def _event_callback(event_type: str, **payload: object) -> None:
        """事件回调：与 api.py 的 _make_session_callback 同签名（kwargs）。"""
        if event_type == "report_ready":
            print(f"[ok] 报告已生成：{payload.get('filename')}")
        elif event_type == "expert_joined":
            print(f"[info] {payload.get('agent')} 已加入")

    summary = await run_summary_report(
        mission,
        provider=provider,
        model_ver="Min",
        model_name=model_name,
        messages=messages,
        event_callback=_event_callback,
        reports_dir=reports_dir,
        report_key=session_id,
        store=store,
        user_id=args.user_id or None,
    )

    # 统计报告章节（验证「四、测试结果」只出现一次）
    import re

    h1 = re.findall(r"^#\s+(.+)$", summary or "", re.MULTILINE)
    print(f"\n[info] 报告一级章节（{len(h1)} 个）：")
    for title in h1:
        print(f"  - {title}")
    duplicate = [t for t in set(h1) if h1.count(t) > 1]
    if duplicate:
        print(f"\n[FAIL] 存在重复章节：{duplicate}", file=sys.stderr)
        return 2
    print("\n[ok] 无重复章节")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
