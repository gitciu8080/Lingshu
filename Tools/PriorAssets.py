"""PriorAssets 工具：把跨任务索引里的同目标历史资产/端点导入当前任务台账。

设计要点：
- 只导入**结构化台账**（assets/endpoints），不导入证据与报告——旧任务的
  evidence_id 在新任务里不存在，带过去会让前端指向空证据，因此一律清空。
- `source` 标记 `prior:<会话前缀>`，测绘视图可辨认来源。
- 去重交给 `MissionState.add_asset` / `add_endpoint`（按 (host,port) 与
  (host,port,method,path) 合并），重复导入幂等。
- 是否导入由 Orchestrator 自行判断：历史摘要已在首轮上下文里，工具只在
  需要把结论固化进当前台账（让测绘/威胁建模视图可见）时调用。
"""

from __future__ import annotations

import json
from typing import Any

from core.TaskState import MissionState
from Tools.tooling import AllowedFunctionTool


def _split(text: str) -> list[str]:
    return [item.strip() for item in str(text or "").split(",") if item.strip()]


def _current_host(mission: MissionState) -> str:
    return str((mission.target_spec or {}).get("host") or mission.target or "").strip()


def create_prior_assets_tool(
    mission: MissionState,
    *,
    user_id: int | None = None,
    current_session_id: str = "",
) -> AllowedFunctionTool:
    """构建 import_prior_assets 工具（闭包绑定 mission / 属主 / 当前会话）。"""

    async def ImportPriorAssets(kinds: str = "assets,endpoints", hosts: str = "") -> str:
        """把同一目标历史任务已登记的资产/端点导入当前任务台账。

        历史侦察摘要已在首轮上下文里给出；只在需要把结论**固化进当前任务**
        （让资产测绘/威胁建模视图可见、后续计划可直接引用）时调用。
        导入按 (host,port)/(host,port,method,path) 合并，重复调用幂等。

        Args:
            kinds: 导入类别，逗号分隔：assets,endpoints（默认两者）。
            hosts: 目标主机，逗号分隔；留空表示当前任务目标主机。
        """
        try:
            from core.asset_index import prior_targets
        except Exception as exc:  # noqa: BLE001
            return f"[不可用] 跨任务索引加载失败：{exc}"

        wanted = [item for item in _split(kinds) if item in {"assets", "endpoints"}]
        if not wanted:
            return "[拒绝] kinds 只能包含 assets / endpoints"

        targets = _split(hosts) or [_current_host(mission)]
        targets = [host for host in targets if host]
        if not targets:
            return "[拒绝] 当前任务没有可用的目标主机，请显式传入 hosts"

        rows: list[dict[str, Any]] = []
        for host in targets:
            try:
                rows.extend(prior_targets(int(user_id or 0), host))
            except Exception as exc:  # noqa: BLE001
                return f"[不可用] 查询历史资产失败（{host}）：{exc}"

        if not rows:
            return (
                f"[无历史记录] {'、'.join(targets)} 在跨任务索引中没有先验资产。"
                "索引只收录已完成任务的台账；如需从旧任务补建，可执行 "
                "`python -m core.asset_index backfill`。"
            )

        asset_count = 0
        endpoint_count = 0
        sessions: set[str] = set()
        for row in rows:
            refs = []
            try:
                refs = json.loads(row.get("session_refs") or "[]")
            except (TypeError, ValueError):
                refs = []
            refs = [str(item) for item in refs if item and item != current_session_id]
            if refs:
                sessions.add(refs[-1])
            source = f"prior:{(refs[-1] if refs else 'unknown')[:8]}"

            if row.get("kind") == "asset" and "assets" in wanted:
                mission.add_asset(
                    str(row.get("host") or ""),
                    row.get("port"),
                    str(row.get("service") or ""),
                    source=source,
                    evidence_ids=[],  # 旧证据 ID 在新任务不存在，必须清空
                    confidence=float(row.get("confidence") or 0),
                )
                asset_count += 1
            elif row.get("kind") == "endpoint" and "endpoints" in wanted:
                mission.add_endpoint(
                    str(row.get("host") or ""),
                    path=str(row.get("path") or "/"),
                    method=str(row.get("method") or "GET"),
                    port=row.get("port"),
                    scheme=str(row.get("scheme") or "http"),
                    status=row.get("status"),
                    title=str(row.get("title") or ""),
                    source=source,
                    evidence_ids=[],
                )
                endpoint_count += 1

        mission.record(
            "Orchestrator",
            "prior_assets_imported",
            assets=asset_count,
            endpoints=endpoint_count,
            hosts=",".join(targets),
            sessions=",".join(sorted(sessions)),
        )
        return (
            f"[已导入] 资产 {asset_count} 条、端点 {endpoint_count} 条"
            f"（目标：{'、'.join(targets)}；来源会话：{'、'.join(sorted(sessions)) or '未知'}）。"
            "已按唯一键合并进当前台账，重复导入不会产生重复项；"
            "证据引用已清空——需要证据时请对当前目标重新验证。"
        )

    return AllowedFunctionTool(ImportPriorAssets, is_concurrency_safe=False)
