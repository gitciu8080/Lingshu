"""asset_index.py — 跨 mission 资产索引（同目标二次渗透复用侦察）

轻量方案：SQLite 表，与 sessions 同库（core.auth.get_db），不做 Postgres 双图。
设计要点（对齐现有语义，避免另起一套）：

- 唯一键照抄 MissionState：资产 ``(host, port)``、端点 ``(host, port, method, path)``。
- **用户隔离**：mission JSON 内没有 user_id，索引主键前缀 ``u{user_id}|``，
  user_id 由 ``session_store.get_session(session_id)`` 反查（CLI 会话归 0 桶）。
- **原始目标落盘、提示层脱敏**：索引保存原始 host/path（否则索引键失效），
  只在 `prior_context()` 拼提示时按「等于当前目标放行、其余过 _redact」处理，
  与 .LongMemory 的既有边界一致。
- 写入失败绝不能影响任务收尾：`index_mission` 整段 try/except；
  SQLite 写复用 session_store 的进程内锁 + 锁竞争退避。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import re
import sqlite3
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

from core.auth import get_db
from core.session_store import _retry_locked_write

logger = logging.getLogger(__name__)

_MAX_SESSION_REFS = 8          # 每个资产保留最近 N 个来源会话
_PRIOR_CONTEXT_MAX_CHARS = 1200
_PRIOR_CONTEXT_DEFAULT_LIMIT = 3
_PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _default_sessions_dir() -> Path:
    """与 api.py 的 _sessions_dir 同一口径（项目根下的 .TaskMemory/sessions）。"""
    return _PROJECT_ROOT / ".TaskMemory" / "sessions"


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="microseconds")


def _norm_host(host: Any) -> str:
    return str(host or "").strip().lower()


def _idx_key(*parts: Any) -> str:
    return "|".join(str(part if part is not None else "") for part in parts)


def _merge_refs(existing: str | None, session_id: str) -> str:
    try:
        refs = json.loads(existing or "[]")
        if not isinstance(refs, list):
            refs = []
    except (TypeError, ValueError):
        refs = []
    refs = [str(item) for item in refs if item]
    if session_id and session_id not in refs:
        refs.append(session_id)
    return json.dumps(refs[-_MAX_SESSION_REFS:], ensure_ascii=False)


@_retry_locked_write
def init_asset_index() -> None:
    """幂等建表；调用方可重复调用（每次连接都建也安全）。"""
    conn = get_db()
    try:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS asset_index (
                key TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL DEFAULT 0,
                host TEXT NOT NULL,
                port INTEGER,
                service TEXT DEFAULT '',
                source TEXT DEFAULT '',
                confidence REAL DEFAULT 0,
                mission_mode TEXT DEFAULT '',
                session_refs TEXT DEFAULT '[]',
                first_seen TEXT DEFAULT '',
                last_seen TEXT DEFAULT ''
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS endpoint_index (
                key TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL DEFAULT 0,
                host TEXT NOT NULL,
                port INTEGER,
                scheme TEXT DEFAULT 'http',
                path TEXT DEFAULT '/',
                method TEXT DEFAULT 'GET',
                status INTEGER,
                title TEXT DEFAULT '',
                source TEXT DEFAULT '',
                session_refs TEXT DEFAULT '[]',
                first_seen TEXT DEFAULT '',
                last_seen TEXT DEFAULT ''
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS finding_index (
                key TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL DEFAULT 0,
                session_id TEXT DEFAULT '',
                source TEXT DEFAULT '',
                service TEXT DEFAULT '',
                cve TEXT DEFAULT '',
                objective TEXT DEFAULT '',
                verified_status TEXT DEFAULT '',
                created_at TEXT DEFAULT '',
                record_at TEXT DEFAULT ''
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS indexed_sessions (
                session_id TEXT PRIMARY KEY,
                mtime REAL DEFAULT 0,
                indexed_at TEXT DEFAULT ''
            )"""
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_asset_user_host ON asset_index(user_id, host)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_endpoint_user_host ON endpoint_index(user_id, host)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_finding_user_session ON finding_index(user_id, session_id)")
        conn.commit()
    finally:
        conn.close()


def _resolve_user_id(session_id: str) -> int:
    """mission JSON 无 user_id：经 sessions 表反查；查不到归 CLI 桶（0）。"""
    if not session_id:
        return 0
    try:
        from core import session_store

        row = session_store.get_session(session_id)
        if row and row.get("user_id") is not None:
            return int(row["user_id"])
    except Exception:  # noqa: BLE001 — 索引降级不阻断
        logger.debug("asset_index: 反查 user_id 失败 session=%s", session_id, exc_info=True)
    return 0


@_retry_locked_write
def _upsert_rows(
    session_id: str,
    user_id: int,
    assets: Iterable[dict[str, Any]],
    endpoints: Iterable[dict[str, Any]],
    findings: Iterable[dict[str, Any]],
) -> dict[str, int]:
    conn = get_db()
    counts = {"assets": 0, "endpoints": 0, "findings": 0}
    mission_mode = ""
    try:
        for asset in assets:
            host = _norm_host(asset.get("host"))
            if not host:
                continue
            port = asset.get("port")
            port = int(port) if port not in (None, "") else None
            key = f"u{user_id}|{_idx_key(host, port)}"
            existing = conn.execute(
                "SELECT session_refs, confidence, first_seen, last_seen FROM asset_index WHERE key = ?",
                (key,),
            ).fetchone()
            first_seen = str(asset.get("first_seen") or "")
            last_seen = str(asset.get("last_seen") or "")
            confidence = float(asset.get("confidence") or 0)
            if existing:
                first_seen = existing["first_seen"] or first_seen
                last_seen = max(str(existing["last_seen"] or ""), last_seen)
                confidence = max(float(existing["confidence"] or 0), confidence)
                refs = _merge_refs(existing["session_refs"], session_id)
                conn.execute(
                    """UPDATE asset_index SET service = COALESCE(NULLIF(?, ''), service),
                       source = COALESCE(NULLIF(?, ''), source), confidence = ?,
                       session_refs = ?, first_seen = ?, last_seen = ? WHERE key = ?""",
                    (
                        str(asset.get("service") or ""), str(asset.get("source") or ""),
                        confidence, refs, first_seen, last_seen, key,
                    ),
                )
            else:
                conn.execute(
                    """INSERT INTO asset_index
                       (key, user_id, host, port, service, source, confidence,
                        mission_mode, session_refs, first_seen, last_seen)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        key, user_id, host, port, str(asset.get("service") or ""),
                        str(asset.get("source") or ""), confidence, mission_mode,
                        _merge_refs(None, session_id), first_seen, last_seen,
                    ),
                )
            counts["assets"] += 1

        for endpoint in endpoints:
            host = _norm_host(endpoint.get("host"))
            if not host:
                continue
            port = endpoint.get("port")
            port = int(port) if port not in (None, "") else None
            method = str(endpoint.get("method") or "GET").upper()
            path = str(endpoint.get("path") or "/")
            key = f"u{user_id}|{_idx_key(host, port, method, path)}"
            existing = conn.execute(
                "SELECT session_refs, first_seen, last_seen FROM endpoint_index WHERE key = ?",
                (key,),
            ).fetchone()
            first_seen = str(endpoint.get("first_seen") or "")
            last_seen = str(endpoint.get("last_seen") or "")
            if existing:
                first_seen = existing["first_seen"] or first_seen
                last_seen = max(str(existing["last_seen"] or ""), last_seen)
                conn.execute(
                    """UPDATE endpoint_index SET status = COALESCE(?, status),
                       title = COALESCE(NULLIF(?, ''), title),
                       source = COALESCE(NULLIF(?, ''), source),
                       session_refs = ?, first_seen = ?, last_seen = ? WHERE key = ?""",
                    (
                        endpoint.get("status"), str(endpoint.get("title") or ""),
                        str(endpoint.get("source") or ""),
                        _merge_refs(existing["session_refs"], session_id),
                        first_seen, last_seen, key,
                    ),
                )
            else:
                conn.execute(
                    """INSERT INTO endpoint_index
                       (key, user_id, host, port, scheme, path, method, status, title,
                        source, session_refs, first_seen, last_seen)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        key, user_id, host, port, str(endpoint.get("scheme") or "http"),
                        path, method, endpoint.get("status"),
                        str(endpoint.get("title") or ""), str(endpoint.get("source") or ""),
                        _merge_refs(None, session_id), first_seen, last_seen,
                    ),
                )
            counts["endpoints"] += 1

        for finding in findings:
            service = str(finding.get("service") or "")
            cve = str(finding.get("cve") or "")
            objective = str(finding.get("objective") or "")
            if not (service or cve or objective):
                continue
            digest = hashlib.sha256(
                f"{service}|{cve}|{objective[:120]}".encode("utf-8")
            ).hexdigest()[:16]
            key = f"u{user_id}|{digest}"
            conn.execute(
                """INSERT OR REPLACE INTO finding_index
                   (key, user_id, session_id, source, service, cve, objective,
                    verified_status, created_at, record_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    key, user_id, session_id, str(finding.get("source") or ""),
                    service, cve, objective[:400],
                    str(finding.get("verified_status") or ""),
                    str(finding.get("created_at") or ""), _now(),
                ),
            )
            counts["findings"] += 1

        if session_id:
            conn.execute(
                """INSERT OR REPLACE INTO indexed_sessions (session_id, mtime, indexed_at)
                   VALUES (?, ?, ?)""",
                (session_id, time.time(), _now()),
            )
        conn.commit()
        return counts
    finally:
        conn.close()


def index_mission(
    session_id: str,
    mission: dict[str, Any] | None,
    *,
    user_id: int | None = None,
) -> dict[str, int]:
    """把一份 mission 快照写入索引；任何异常都吞掉（不得影响任务收尾）。"""
    if not mission:
        return {"assets": 0, "endpoints": 0, "findings": 0}
    try:
        init_asset_index()
        owner = _resolve_user_id(session_id) if user_id is None else int(user_id)

        # 历史漏洞：attack_chain 里带 service/cve/objective 的步骤；
        # 验证状态经 evidence_id 反查 evidence_records
        status_by_evidence = {
            str(item.get("id")): str((item.get("verification") or {}).get("status") or "")
            for item in (mission.get("evidence_records") or [])
            if isinstance(item, dict)
        }
        findings: list[dict[str, Any]] = []
        for step in mission.get("attack_chain") or []:
            if not isinstance(step, dict):
                continue
            findings.append({
                "source": str(step.get("service") or ""),
                "service": str(step.get("service") or ""),
                "cve": str(step.get("cve") or ""),
                "objective": str(step.get("objective") or ""),
                "verified_status": status_by_evidence.get(str(step.get("evidence_id") or ""), ""),
                "created_at": str(step.get("timestamp") or ""),
            })

        return _upsert_rows(
            session_id,
            owner,
            [item for item in (mission.get("assets") or []) if isinstance(item, dict)],
            [item for item in (mission.get("endpoints") or []) if isinstance(item, dict)],
            findings,
        )
    except Exception:  # noqa: BLE001 — 索引是增强能力，失败只记日志
        logger.warning("asset_index: 写入失败 session=%s", session_id, exc_info=True)
        return {"assets": 0, "endpoints": 0, "findings": 0}


def index_mission_safely(session_id: str, mission: Any) -> None:
    """给收尾路径用的薄封装：接受 MissionState 或 dict，永不抛异常。"""
    try:
        payload = mission.to_dict() if hasattr(mission, "to_dict") else mission
        index_mission(session_id, payload)  # type: ignore[arg-type]
    except Exception:  # noqa: BLE001
        logger.debug("asset_index: index_mission_safely 失败 session=%s", session_id, exc_info=True)


# ── 回填 ────────────────────────────────────────────────


def backfill(
    directory: Path | str | None = None,
    *,
    limit: int = 0,
    force: bool = False,
) -> dict[str, int]:
    """扫描 .TaskMemory/sessions/*.json 建立索引；未变化的会话跳过（除非 force）。"""
    root = Path(directory) if directory else _default_sessions_dir()
    init_asset_index()
    stats = {"files": 0, "indexed": 0, "skipped": 0, "failed": 0}

    conn = get_db()
    try:
        known = {
            row["session_id"]: float(row["mtime"] or 0)
            for row in conn.execute("SELECT session_id, mtime FROM indexed_sessions")
        }
    finally:
        conn.close()

    paths = sorted(
        root.glob("*.json"),
        key=lambda path: path.stat().st_mtime if path.exists() else 0,
        reverse=True,
    )
    if limit > 0:
        paths = paths[:limit]

    for path in paths:
        stats["files"] += 1
        try:
            mtime = path.stat().st_mtime
            session_id = path.stem
            if not force and known.get(session_id, 0) >= mtime:
                stats["skipped"] += 1
                continue
            mission = json.loads(path.read_text(encoding="utf-8"))
            result = index_mission(session_id, mission)
            if result["assets"] or result["endpoints"] or result["findings"]:
                stats["indexed"] += 1
            else:
                stats["skipped"] += 1
        except Exception:  # noqa: BLE001
            stats["failed"] += 1
            logger.debug("asset_index: 回填失败 %s", path, exc_info=True)
    return stats


def start_backfill_thread(*, limit: int = 0) -> threading.Thread:
    """启动后台回填（不阻塞服务启动）。"""
    thread = threading.Thread(
        target=lambda: backfill(limit=limit),
        name="asset-index-backfill",
        daemon=True,
    )
    thread.start()
    return thread


# ── 读取 ────────────────────────────────────────────────


_REDACT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"https?://\S+", re.IGNORECASE), "[已脱敏 URL]"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[已脱敏目标]"),
    (re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}(?:%\w+)?"), "[已脱敏目标]"),
    (re.compile(r"\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b"), "[已脱敏域名]"),
    (re.compile(r"(?:flag|ctf|nssctf)\{[^}\r\n]{1,512}\}", re.IGNORECASE), "[已脱敏 Flag]"),
    (re.compile(r"(?i)\b(api[_-]?key|token|password|secret)\s*[:=]\s*\S+"), r"\1=[已脱敏]"),
]


def _redact_other_hosts(text: str, allowed_hosts: set[str]) -> str:
    """除当前目标外的 host 脱敏。

    刻意不复用 ``Tools.AgenticMemory._redact``：那个函数末尾会
    ``" ".join(value.split())[:300]``（压成单行 + 截 300 字），用于给模型看的
    短提示，直接套在整段摘要上会丢掉全部排版。这里用同一组正则做局部替换，
    保留多行结构与长度上限（由调用方控制）。
    """
    if not text:
        return text
    markers: list[tuple[str, str]] = []
    for index, host in enumerate(sorted(allowed_hosts, key=len, reverse=True)):
        if not host:
            continue
        marker = f"\x01{index}\x01"
        if host in text:
            text = text.replace(host, marker)
            markers.append((marker, host))
    for pattern, replacement in _REDACT_PATTERNS:
        text = pattern.sub(replacement, text)
    for marker, host in markers:
        text = text.replace(marker, host)
    return text


def prior_context(
    user_id: int,
    target_host: str,
    *,
    limit: int = _PRIOR_CONTEXT_DEFAULT_LIMIT,
) -> str:
    """按当前目标主机查历史侦察，返回可注入提示的摘要（≤1200 字）。

    host 精确匹配（不做网段扩张——网段属范围审批语义，不由索引代劳）。
    当前目标的 host 原样保留，其他来源 host 脱敏。
    """
    host = _norm_host(target_host)
    if not host:
        return ""
    try:
        init_asset_index()
    except Exception:  # noqa: BLE001
        return ""

    conn = get_db()
    try:
        assets = [
            dict(row)
            for row in conn.execute(
                """SELECT host, port, service, confidence, session_refs, last_seen
                   FROM asset_index WHERE user_id = ? AND host = ?
                   ORDER BY (port IS NULL), port LIMIT 40""",
                (int(user_id), host),
            )
        ]
        if not assets:
            return ""
        endpoints = [
            dict(row)
            for row in conn.execute(
                """SELECT path, method, status, title, session_refs
                   FROM endpoint_index WHERE user_id = ? AND host = ?
                   ORDER BY path LIMIT 20""",
                (int(user_id), host),
            )
        ]
        refs: list[str] = []
        for row in assets + endpoints:
            try:
                refs.extend(json.loads(row.get("session_refs") or "[]"))
            except (TypeError, ValueError):
                continue
        session_ids = list(dict.fromkeys(refs))[-limit:]
        findings: list[dict[str, Any]] = []
        if session_ids:
            placeholders = ",".join("?" for _ in session_ids)
            findings = [
                dict(row)
                for row in conn.execute(
                    f"""SELECT session_id, service, cve, objective, verified_status, created_at
                        FROM finding_index
                        WHERE user_id = ? AND session_id IN ({placeholders})
                        ORDER BY record_at DESC LIMIT 12""",
                    (int(user_id), *session_ids),
                )
            ]
    finally:
        conn.close()

    ports: list[str] = []
    for asset in assets:
        port = asset.get("port")
        service = str(asset.get("service") or "").split()[0] if asset.get("service") else ""
        if port and service:
            ports.append(f"{port}/{service}")
        elif port:
            ports.append(str(port))
        elif service:
            ports.append(service)
        # 端口与服务都缺失时不占位，避免摘要里出现孤立的 "?"
    verified = sum(1 for item in findings if item.get("verified_status") == "verified")
    lines = [
        f"【历史侦察摘要（同目标 {host}）】",
        f"共 {len(assets)} 个端口记录、{len(endpoints)} 个已登记端点"
        + (f"、{len(findings)} 条历史漏洞（已验证 {verified}）" if findings else ""),
        "端口：" + ("、".join(ports[:20]) or "—"),
    ]
    if endpoints:
        # 路径来自报告正则抽取，可能带反引号/标点脏尾：只保留路径本体
        def _clean(path: str) -> str:
            raw = str(path or "/").strip()
            cut = re.search(r"[\s`'\"<>;,，。、（）()【】]", raw)
            if cut and cut.start() > 0:
                raw = raw[:cut.start()]
            return raw or "/"

        sample = "、".join(
            f"{item.get('method') or 'GET'} {_clean(item.get('path') or '/')}"
            for item in endpoints[:8]
        )
        lines.append(f"端点样例：{sample}")
    if findings:
        lines.append("历史漏洞：")
        for item in findings[:6]:
            parts = [str(part) for part in (item.get("cve"), item.get("service")) if part]
            label = " / ".join(parts) or "漏洞"
            status = {"verified": "✓已验证", "failed": "✗验证失败"}.get(
                str(item.get("verified_status") or ""), "未验证")
            objective = str(item.get("objective") or "")[:60]
            lines.append(f"- {label}（{status}）{objective}")
    lines.append(
        "以上来自历史任务，可直接复用已有侦察结论，避免重复扫描；"
        "需要并入当前资产台账时调用 import_prior_assets。"
    )
    text = "\n".join(lines)
    if len(text) > _PRIOR_CONTEXT_MAX_CHARS:
        text = text[:_PRIOR_CONTEXT_MAX_CHARS] + "…"
    return _redact_other_hosts(text, {host})


def prior_targets(user_id: int, host: str) -> list[dict[str, Any]]:
    """供 import_prior_assets 工具用：返回同目标的资产/端点明细。"""
    host = _norm_host(host)
    if not host:
        return []
    init_asset_index()
    conn = get_db()
    try:
        assets = [
            dict(row)
            for row in conn.execute(
                """SELECT host, port, service, confidence, session_refs
                   FROM asset_index WHERE user_id = ? AND host = ?
                   ORDER BY (port IS NULL), port""",
                (int(user_id), host),
            )
        ]
        endpoints = [
            dict(row)
            for row in conn.execute(
                """SELECT host, port, scheme, path, method, status, title, session_refs
                   FROM endpoint_index WHERE user_id = ? AND host = ?
                   ORDER BY path""",
                (int(user_id), host),
            )
        ]
    finally:
        conn.close()
    return [{"kind": "asset", **row} for row in assets] + [
        {"kind": "endpoint", **row} for row in endpoints
    ]


def index_stats(user_id: int | None = None) -> dict[str, int]:
    """索引规模（运维/仪表板备用）。"""
    init_asset_index()
    where = "" if user_id is None else " WHERE user_id = ?"
    params: tuple[Any, ...] = () if user_id is None else (int(user_id),)
    conn = get_db()
    try:
        return {
            "assets": conn.execute(f"SELECT COUNT(*) FROM asset_index{where}", params).fetchone()[0],
            "endpoints": conn.execute(f"SELECT COUNT(*) FROM endpoint_index{where}", params).fetchone()[0],
            "findings": conn.execute(f"SELECT COUNT(*) FROM finding_index{where}", params).fetchone()[0],
            "sessions": conn.execute("SELECT COUNT(*) FROM indexed_sessions").fetchone()[0],
        }
    finally:
        conn.close()


def _main() -> None:
    parser = argparse.ArgumentParser(description="灵枢跨任务资产索引")
    sub = parser.add_subparsers(dest="command", required=True)
    backfill_parser = sub.add_parser("backfill", help="扫描 mission JSON 建立索引")
    backfill_parser.add_argument("--limit", type=int, default=0, help="只处理最近 N 个（0=全部）")
    backfill_parser.add_argument("--force", action="store_true", help="忽略 mtime 强制重建")
    stats_parser = sub.add_parser("stats", help="查看索引规模")
    stats_parser.add_argument("--user-id", type=int, default=None)
    query_parser = sub.add_parser("context", help="查看某目标的先验上下文")
    query_parser.add_argument("--user-id", type=int, required=True)
    query_parser.add_argument("--host", required=True)

    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    if args.command == "backfill":
        print(json.dumps(backfill(limit=args.limit, force=args.force), ensure_ascii=False))
    elif args.command == "stats":
        print(json.dumps(index_stats(args.user_id), ensure_ascii=False))
    elif args.command == "context":
        print(prior_context(args.user_id, args.host) or "(无历史记录)")


if __name__ == "__main__":
    _main()
