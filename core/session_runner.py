"""会话运行时容器（常驻 Runner 的地基）。

现状：`run_mission` 是"prepare → 主循环 → finalize"全在一个函数体里的一次性流程，
回合之间没有任何对象持有状态，所以每次续跑都要重建模型、专家 LazyAgent 与工作区
句柄——这就是 2~5 秒冷启动的来源。

这个模块只做一件事：**定义"跨回合应该活下来什么"**。它不创建、不销毁、不接线，
也不改 `run_mission` 的任何一行。接线是下一步（见文件末尾的接线约定）。

边界：
- `MissionRuntime` 只持有引用，生命周期由未来的 `SessionRunner` 负责；
- 每回合重建的东西（event callback 绑定、token 计数上下文）刻意不进来；
- 回收判据只依赖单调时钟，不依赖 wall clock，避免系统改时间导致误判。
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable

DEFAULT_IDLE_TTL_SECONDS = 1800.0


@dataclass
class MissionRuntime:
    """一次会话在内存里的全部常驻状态。

    Attributes:
        mission: 权威任务状态；回合之间只能由调度者改。
        store: MissionStore，checkpoint/save 用。
        workspace: LocalWorkspace 句柄（工作区不随回合重建）。
        models: 角色 → 模型实例。续跑复用同一批实例，退避熔断状态才不丢。
        experts: 角色 → LazyAgent。物化后跨回合复用，但目标变化时要 reset。
        approval_broker: 人工审批协调器；跨回合存活，否则挂起的审批会丢失。
        scope_registry: 授权范围注册表（含观测对象轨）。
        event_callback: 事件出口；每回合由 api 层重新绑定到当前 SSE 订阅。
        agent_tasks: 子 Agent 任务注册表，取消时按它穿透。
        steering_state: 运行时追加指令队列（回合内插话）。
        run_mode / mission_mode: 固化在会话上的模式，回合间不变。
        target / goal / workdir: 任务三要素，续跑要原样复用。
        created_at / last_turn_at: 单调时钟，供 TTL 回收判据。
        turns: 已执行回合数（观测与预算用）。
    """

    mission: Any
    store: Any
    workspace: Any = None
    models: dict[str, Any] = field(default_factory=dict)
    experts: dict[str, Any] = field(default_factory=dict)
    approval_broker: Any = None
    scope_registry: Any = None
    event_callback: Callable[..., Any] | None = None
    agent_tasks: set[Any] = field(default_factory=set)
    steering_state: dict[str, Any] = field(default_factory=dict)
    run_mode: str = "standard"
    mission_mode: str = ""
    target: str = ""
    goal: str = ""
    workdir: str = ""
    created_at: float = field(default_factory=time.monotonic)
    last_turn_at: float = field(default_factory=time.monotonic)
    turns: int = 0

    # ── 生命周期辅助 ──────────────────────────────

    def touch(self) -> None:
        """标记一次回合开始/结束，刷新空闲计时。"""
        self.last_turn_at = time.monotonic()
        self.turns += 1

    def idle_seconds(self, now: float | None = None) -> float:
        clock = time.monotonic() if now is None else float(now)
        return max(0.0, clock - self.last_turn_at)

    def should_recycle(
        self,
        ttl_seconds: float = DEFAULT_IDLE_TTL_SECONDS,
        now: float | None = None,
    ) -> bool:
        """空闲超时即建议回收（回收前必须先存 agent_state 快照）。"""
        return self.idle_seconds(now) >= float(ttl_seconds)

    def summary(self) -> dict[str, Any]:
        """健康/日志用摘要：不暴露对象地址，只给规模与模式。"""
        return {
            "run_mode": self.run_mode,
            "mission_mode": self.mission_mode,
            "turns": self.turns,
            "idle_seconds": round(self.idle_seconds(), 1),
            "models": sorted(self.models),
            "experts": sorted(self.experts),
            "experts_loaded": sorted(
                name for name, expert in self.experts.items()
                if getattr(expert, "loaded", False)
            ),
            "agent_tasks": len(self.agent_tasks),
            "approval_pending": bool(
                getattr(self.approval_broker, "waiting", False),
            ),
        }


# ── 接线约定（下一步实现 SessionRunner 时遵守）──────────────────
#
# 1. prepare 阶段：把 run_mission 里创建的 mission/store/workspace/models/
#    experts/approval_broker/scope_registry 存进 MissionRuntime，后续代码改读
#    runtime.*；此步只搬赋值，不改控制流，用现有用例守行为等价。
# 2. serve 阶段：每回合开始 touch()；结束把 event_callback 重绑到当前订阅，
#    不要长期持有旧的闭包（否则 SSE 重连后事件会丢）。
# 3. idle 判据：回合之间无在跑任务且队列为空 → DB status=idle；TTL 到期前
#    先落 agent_state 快照再释放 runtime，新消息按快照重建（复用
#    run_mission(restored_agent_state=...)）。
# 4. 回收只依赖单调时钟；`should_recycle` 是唯一判据，不要在别处另算。


def verify_bindings(runtime: MissionRuntime, **expected: Any) -> dict[str, bool]:
    """校验 runtime 字段与调用方局部变量指向同一对象。

    迁移期最容易出现的中间态是"一半读 runtime、一半读局部变量"——只要两边
    指向同一对象就无害，一旦分叉就是读旧状态。这个检查把分叉变成可见的问题，
    调用方应在 prepare 结束时跑一次并记审计（不抛异常，避免把检查本身变成
    新的故障点）。

    Returns:
        字段名 → 是否一致；缺失字段返回 False。
    """
    return {
        name: getattr(runtime, name, None) is value
        for name, value in expected.items()
    }
