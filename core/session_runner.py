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

import hashlib
import json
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
        analysis_lock: Attack/Reserve 共用的 Analysis 互斥锁。复用专家时必须
            沿用同一把锁——复用后的两个专家仍调用同一个 Analysis 实例，
            换新锁等于把互斥失效。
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
    analysis_lock: Any = None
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

    # ── 事件出口 ──────────────────────────────

    def emit(self, event_type: str, **fields: Any) -> None:
        """事件出口代理：永远转发给**当前**绑定的 event_callback。

        跨回合复用的对象（专家 LazyAgent、常驻工具）应持有这个代理，而不是
        某一回合构造的闭包；新一轮把 ``event_callback`` 重绑到当前 SSE 订阅
        后，它们的输出自动落到新订阅上，不会写进已断开的旧队列。
        """
        callback = self.event_callback
        if callback is not None:
            callback(event_type, **fields)


# ── 会话回合状态机 ──────────────────────────────
#
# MissionRuntime 回答"跨回合活下来什么"，SessionRunner 回答"回合之间是什么
# 状态、什么时候该回收"。它不执行任务、不碰 DB：api 层问它要不要回收，它只
# 给出判据与回收计划——真正的快照、释放、投影仍由接线方执行（见下方约定）。

IDLE = "idle"
ACTIVE = "active"
CLOSED = "closed"

END_POLICY_AUTO = "auto"      # 任务终态即会话终态（当前对外行为）
END_POLICY_MANUAL = "manual"  # 任务终态后会话保持 idle，等下一条消息或显式结束


class RunnerBusyError(RuntimeError):
    """有在跑的任务或挂起的审批时试图回收/结束回合。"""


@dataclass
class SessionRunner:
    """一次会话的回合生命周期。

    Attributes:
        runtime: 常驻状态容器；runner 只是它的状态机外壳。
        end_policy: auto = 任务终态映射为会话终态（现状）；manual = 会话
            不随任务终态关闭，投影为 idle 并可继续对话。
        idle_ttl_seconds: 空闲多久后建议回收（先快照再释放）。
        status: idle / active / closed。
        closed_at: 回收时刻（单调时钟，观测用）。
    """

    runtime: MissionRuntime
    end_policy: str = END_POLICY_AUTO
    idle_ttl_seconds: float = DEFAULT_IDLE_TTL_SECONDS
    status: str = IDLE
    closed_at: float | None = None

    # ── 回合边界 ──────────────────────────────

    def begin_turn(self) -> int:
        """标记一回合开始，返回这是第几回合（从 1 起）。

        Raises:
            RuntimeError: 已回收（需按快照重建）或上回合尚未结束。
        """
        if self.status == CLOSED:
            raise RuntimeError("会话已回收，新消息须按快照重建 runtime 后再开回合")
        if self.status == ACTIVE:
            raise RuntimeError("上一回合尚未结束，禁止并发开回合")
        self.runtime.touch()
        self.status = ACTIVE
        return self.runtime.turns

    def end_turn(self, now: float | None = None) -> str:
        """标记回合结束；空闲计时从回合结束时刻起算。

        Returns:
            回合结束后的状态（idle）。
        """
        if self.status != ACTIVE:
            raise RuntimeError(f"当前状态 {self.status} 没有可结束的回合")
        self.runtime.last_turn_at = time.monotonic() if now is None else float(now)
        self.status = IDLE
        return self.status

    # ── 回收判据 ──────────────────────────────

    def busy(self) -> bool:
        """有在跑的子 Agent 任务或挂起的审批时不可回收。"""
        return bool(self.runtime.agent_tasks) or bool(
            getattr(self.runtime.approval_broker, "waiting", False),
        )

    def should_recycle(self, now: float | None = None) -> bool:
        """idle 且无在跑任务且超过 TTL 才建议回收。"""
        if self.status != IDLE or self.busy():
            return False
        return self.runtime.should_recycle(self.idle_ttl_seconds, now)

    def recycle(self, now: float | None = None) -> dict[str, Any]:
        """按当前判据回收，返回给接线方的回收计划。

        真正的落盘（agent_state 快照）与释放由调用方执行；这里只推进状态，
        保证"回收"这个动作不会在 active/忙时发生。

        Raises:
            RunnerBusyError: 状态不是 idle，或仍有任务/审批未收。
        """
        clock = time.monotonic() if now is None else float(now)
        if self.status != IDLE:
            raise RunnerBusyError(f"状态 {self.status} 不可回收")
        if self.busy():
            raise RunnerBusyError("仍有在跑任务或挂起审批，回收会丢上下文")
        idle = self.runtime.idle_seconds(clock)
        self.status = CLOSED
        self.closed_at = clock
        return {
            "reason": "idle_ttl",
            "idle_seconds": round(idle, 1),
            # 快照由 api 层按调度者角色落盘（orchestrator/captain）；
            # 释放顺序固定为 workspace 最后（MCP/进程句柄在 finally 收）。
            "snapshot_roles": [
                "captain" if self.runtime.run_mode == "fast" else "orchestrator",
            ],
            "release": ["agent_tasks", "experts", "models", "workspace"],
        }

    # ── 投影与观测 ────────────────────────────

    def projection_status(self) -> str:
        """DB/UI 状态：只有 active 与 idle 两态（closed 对外仍显示 idle）。"""
        return ACTIVE if self.status == ACTIVE else IDLE

    def mission_terminal_ends_session(self) -> bool:
        """任务到达终态时，本次会话是否随之结束（auto 策略）。"""
        return self.end_policy == END_POLICY_AUTO

    def summary(self) -> dict[str, Any]:
        return {
            **self.runtime.summary(),
            "status": self.status,
            "end_policy": self.end_policy,
            "busy": self.busy(),
        }


# ── 接线约定（下一步把 SessionRunner 接进 api/main 时遵守）──────────
#
# 1. prepare 阶段：把 run_mission 里创建的 mission/store/workspace/models/
#    experts/approval_broker/scope_registry 存进 MissionRuntime，后续代码改读
#    runtime.*；此步只搬赋值，不改控制流，用现有用例守行为等价。
# 2. serve 阶段：每回合 begin_turn()；结束 end_turn()，并把 event_callback
#    重绑到当前订阅，不要长期持有旧的闭包（否则 SSE 重连后事件会丢）。
# 3. idle 判据：回合之间无在跑任务且队列为空 → DB status=idle；TTL 到期前
#    先落 agent_state 快照再释放 runtime，新消息按快照重建（复用
#    run_mission(restored_agent_state=...)）。idle 是新增 DB 状态值，接线时
#    必须同步 core/retention.py 与 reconcile：idle 不是终态，工作区不得清理。
# 4. 回收只依赖单调时钟；`should_recycle` 是唯一判据，不要在别处另算。
# 5. 回合销毁：run_mission 的 finally 目前无条件 close agents/workspace。接入常驻
#    时把"每回合必做"（取消 task、终止进程组）与"释放 runtime 才做"
#    （close_attack/reverse、unpin/close workspace）分开，后者跟随 recycle。
# 6. 复用：resume/continuation 传入既有 runtime 时，mission 以 runtime 实例为
#    准；若磁盘状态被外部进程改写，则以磁盘为权威重建（不能用旧实例静默覆盖）。
#    models/experts 已挂载且模型键未变时不重建——这是省掉冷启动的关键一步。
# 7. api：_active_sessions 挂 SessionRunner；任务终态后不立即释放 runtime，
#    TTL 巡检命中 should_recycle 再快照 + recycle；idle 期间的投影与保留策略
#    按第 3 条处理。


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


def mission_digest(mission: Any) -> str:
    """任务状态的内容指纹（规范化 JSON 的 SHA-256）。

    用于判断内存实例与磁盘快照是否等价。刻意用 to_dict 全量比较而不是
    (events 长度, checkpoint_seq) 之类的轻量标记：轻量标记漏掉"只改字段不写
    审计"的外部编辑，而那种分叉恰恰是最危险的。
    """
    payload = mission.to_dict()
    canonical = json.dumps(
        payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def runtime_matches_disk(runtime: MissionRuntime, disk_mission: Any) -> bool:
    """内存里的 mission 是否与磁盘快照一致（一致才允许复用 runtime）。

    不一致意味着有外部进程（CLI、另一个 worker）改过权威状态；此时必须以
    磁盘为准重建，不能用旧内存实例覆盖——那会把外部变更静默吞掉。
    """
    memory = getattr(runtime, "mission", None)
    if memory is None or disk_mission is None:
        return False
    if getattr(memory, "session_id", None) != getattr(disk_mission, "session_id", None):
        return False
    return mission_digest(memory) == mission_digest(disk_mission)
