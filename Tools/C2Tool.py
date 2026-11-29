"""C2 工具工厂：Orchestrator（标准）与 Captain（快速）共用同一个 c2 工具。

为什么单独一个模块：`Tools/C2.py` 是 RPC 封装（大量既有测试直接注入传输层），
不应该反向依赖 `Tools/tooling.py`。这里只负责把动作目录包成 AgentScope 工具，
并关闭内联实现里最容易漂移的东西——动作白名单、`c2_actions` 记录格式与审计。

约束：
- 内层 `c2(...)` 的签名与 docstring 必须保持原样：AgentScope 从中解析 JSON
  schema，改成 *args/**kwargs 会让模型看不到参数说明。
- `is_concurrency_safe=False`：msfrpcd 会话状态不是并行安全的。
- Agent 无法写 `mission.c2_approved`；授权只在创建任务时授予。
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from Tools.tooling import AllowedFunctionTool

# 写入 mission.c2_actions 的字段白名单。target 是 listener 的 lhost:lport
# 展示键，必须保留（旧实现漏了它，导致作战台只能靠 lhost/lport 拼）。
_RECORD_KEYS = (
    "host", "target", "session_id", "job_id", "path",
    "payload", "lhost", "lport",
)


def create_c2_tool(
    *,
    mission: Any,
    store: Any,
    scope_registry: Any = None,
    workspace_root: str | Path | None = None,
    c2_module: Any = None,
    name: str = "c2",
) -> AllowedFunctionTool:
    """构造 C2 工具（动作目录封闭，见 Tools/C2.py）。

    Args:
        mission: MissionState；提供 c2_approved 授权位、c2_actions 与审计。
        store: MissionStore；动作后写 checkpoint。
        scope_registry: 会话目标的范围校验（exec/kill_session 必需）。
        workspace_root: generate 的落盘根（会话工作区）。
        c2_module: 测试注入点；默认惰性导入 Tools.C2。
        name: 工具名（默认 c2）。
    """
    _c2 = c2_module
    if _c2 is None:
        from Tools import C2 as _c2  # 惰性导入：保持本模块可独立测试

    def _record_c2(action: str, result: dict[str, Any]) -> None:
        record = {
            "action": action,
            **{
                key: result.get(key) for key in _RECORD_KEYS
                if result.get(key) not in (None, "")
            },
        }
        if action == "exec":
            record["command"] = str(result.get("command") or "")[:180]
            record["output_chars"] = len(str(result.get("output") or ""))
        mission.c2_actions.append(record)
        if len(mission.c2_actions) > 100:
            del mission.c2_actions[:-100]
        mission.record(
            "Orchestrator", "c2_action", action=action,
            **{key: value for key, value in record.items() if key != "action"},
        )
        store.checkpoint(mission, f"c2_{action}")

    async def c2(
        action: str,
        payload: str = "",
        lhost: str = "",
        lport: int = 0,
        job_id: str = "",
        session_id: str = "",
        command: str = "",
        fmt: str = "elf",
        output: str = "",
        timeout: int = 20,
    ) -> str:
        """C2 作战通道（Metasploit RPC）：监听器、会话命令与载荷生成。

        授权只能在创建任务时勾选 C2（c2_approved）；未授权时所有动作都会被
        拒绝。会话命令与结束会话还要求会话主机在授权范围内。

        Args:
            action: status / listener / sessions / exec / stop_job / kill_session / generate
            payload: 反向 payload（白名单：linux|windows x64|x86 的 meterpreter/shell reverse_tcp）
            lhost: 回连地址，仅本机地址或 LINGSHU_C2_LHOST_ALLOWLIST 白名单
            lport: 监听端口（1..65535）
            job_id: listener 作业 id（stop_job 用）
            session_id: 会话 id（exec / kill_session 用）
            command: 单行命令（exec 用；拒绝多行脚本）
            fmt: 载荷格式 elf / exe / raw / ps1 / python（generate 用）
            output: 工作区内相对输出路径（generate 用）
            timeout: exec 收集输出的最长秒数（默认 20）
        """
        act = str(action or "").strip().lower()
        try:
            if act == "status":
                status = await _c2.status()
                if not status.get("available"):
                    return f"[C2 不可用] {status.get('error') or 'msfrpcd 未就绪'}"
                jobs = status.get("jobs") or []
                sessions = status.get("sessions") or []
                lines = [
                    f"[C2 状态] msfrpcd {status.get('version') or '?'} 可用",
                    f"- 监听作业：{len(jobs)}",
                    *[f"  · {job['id']} {job['name']}" for job in jobs[:10]],
                    f"- 活动会话：{len(sessions)}",
                    *[
                        f"  · {item['id']} {item['type']} @ {item['host']} "
                        f"via {item['via']}"
                        for item in sessions[:10]
                    ],
                ]
                return "\n".join(lines)
            if act == "listener":
                result = await _c2.start_listener(
                    payload, lhost, lport, mission=mission,
                )
                _record_c2("listener", {
                    **result, "target": f"{result['lhost']}:{result['lport']}",
                })
                return (
                    f"[C2 监听器已启动] job={result['job_id']} "
                    f"payload={result['payload']} "
                    f"lhost={result['lhost']} lport={result['lport']}\n"
                    "等待目标回连后，用 action=sessions 查看会话。"
                )
            if act in {"sessions", "list_sessions"}:
                sessions = await _c2.list_sessions(mission=mission)
                if not sessions:
                    return "[C2 会话] 当前没有活动会话。"
                return "\n".join([
                    "[C2 会话]",
                    *[
                        f"- {item['id']} {item['type']} @ {item['host']} "
                        f"via {item['via']} | {item['info']}"
                        for item in sessions
                    ],
                ])
            if act == "exec":
                result = await _c2.session_exec(
                    session_id, command,
                    mission=mission,
                    scope_registry=scope_registry,
                    timeout=float(timeout),
                )
                _record_c2("exec", result)
                note = "\n（输出已截断，完整结果见会话工作区）" if result["truncated"] else ""
                return (
                    f"[C2 会话输出] {result['host']}（session {result['session_id']}）\n"
                    f"$ {result['command']}\n{result['output'] or '（无输出）'}{note}"
                )
            if act == "stop_job":
                result = await _c2.stop_job(job_id, mission=mission)
                _record_c2("stop_job", result)
                return f"[C2 监听器已停止] job={result['job_id']}"
            if act == "kill_session":
                result = await _c2.kill_session(
                    session_id, mission=mission, scope_registry=scope_registry,
                )
                _record_c2("kill_session", result)
                return f"[C2 会话已结束] {result['session_id']} @ {result['host']}"
            if act == "generate":
                if not workspace_root:
                    return "[C2 载荷生成失败] 当前任务没有工作区，无法落盘。"
                result = await _c2.generate_payload(
                    payload, lhost, lport,
                    root=workspace_root, output=output, fmt=fmt,
                    mission=mission,
                )
                _record_c2("generate", result)
                return (
                    f"[C2 载荷已生成] {result['path']} "
                    f"({result['size']} bytes, sha256={result['sha256'][:16]}…)\n"
                    f"payload={result['payload']} lhost={result['lhost']} "
                    f"lport={result['lport']} format={result['format']}"
                )
            return (
                f"[C2 未知动作] {act or '(空)'}；可用: "
                "status / listener / sessions / exec / stop_job / kill_session / generate"
            )
        except _c2.C2Error as exc:
            return f"[C2 拒绝] {exc}"
        except _c2.C2Unavailable as exc:
            return f"[C2 不可用] {exc}"

    return AllowedFunctionTool(
        c2, name=name, is_concurrency_safe=False,
    )
