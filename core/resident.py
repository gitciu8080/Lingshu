"""常驻会话注册表：保存未到期的会话容器，并给出回收清单。

职责边界（刻意保持窄）：
- 只存引用与元数据，**不释放任何资源**——释放需要 async 与 agent 依赖，
  由 api 层在回收时执行；
- 回收判据唯一来源是 ``SessionRunner.should_recycle``（单调时钟 + idle +
  无在跑任务/挂起审批），这里不另算；
- ``sweep`` 取出即移除：调用方释放失败也不会重复进入回收队列，资源最终由
  进程退出兜底。重复回收同一个容器比漏回收更危险（会关掉正在用的句柄），
  所以宁可丢条目也不留半开状态。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from core.session_runner import IDLE, SessionRunner


@dataclass
class ResidentEntry:
    """一个还活着的会话：session_id → runner（内含 MissionRuntime）。"""

    session_id: str
    runner: SessionRunner
    user_id: int | None = None


class ResidentRegistry:
    """session_id → ResidentEntry 的内存表。

    线程/协程安全假设：只在事件循环线程里读写（api 层全部是 async 上下文），
    不额外加锁。
    """

    def __init__(self) -> None:
        self._entries: dict[str, ResidentEntry] = {}

    def put(
        self,
        session_id: str,
        runner: SessionRunner,
        *,
        user_id: int | None = None,
    ) -> ResidentEntry:
        entry = ResidentEntry(session_id=session_id, runner=runner, user_id=user_id)
        self._entries[session_id] = entry
        return entry

    def get(self, session_id: str) -> ResidentEntry | None:
        return self._entries.get(session_id)

    def pop(self, session_id: str) -> ResidentEntry | None:
        return self._entries.pop(session_id, None)

    def sweep(self, now: float | None = None) -> list[ResidentEntry]:
        """取出所有满足回收判据的条目（取出即从表中移除）。"""
        expired = [
            entry for entry in self._entries.values()
            if entry.runner.should_recycle(now)
        ]
        for entry in expired:
            self._entries.pop(entry.session_id, None)
        return expired

    def clear(self) -> list[ResidentEntry]:
        """清空并返回全部条目（进程退出时统一释放用）。"""
        entries = list(self._entries.values())
        self._entries.clear()
        return entries

    def trim(self, limit: int) -> list[ResidentEntry]:
        """条目数超过上限时按最近使用时间淘汰最旧的 idle 条目。

        只淘汰 idle：busy/非 idle 的条目要么正在收尾，要么是状态异常，
        交给 sweep 的 TTL 判据处理，不在这里强杀。
        """
        if len(self._entries) <= limit:
            return []
        ordered = sorted(
            self._entries.values(),
            key=lambda entry: entry.runner.runtime.last_turn_at,
        )
        evicted: list[ResidentEntry] = []
        for entry in ordered:
            if len(self._entries) <= limit:
                break
            if entry.runner.status != IDLE or entry.runner.busy():
                continue
            del self._entries[entry.session_id]
            evicted.append(entry)
        return evicted

    def __len__(self) -> int:
        return len(self._entries)

    def summary(self) -> dict[str, Any]:
        """观测摘要：不暴露对象地址。"""
        return {
            "size": len(self._entries),
            "sessions": sorted(self._entries),
            "idle_seconds": {
                sid: round(entry.runner.runtime.idle_seconds(), 1)
                for sid, entry in self._entries.items()
            },
        }
