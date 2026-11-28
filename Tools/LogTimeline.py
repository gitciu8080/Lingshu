"""时间线构建（蓝队取证）：把多份日志/证据归一成一条按时间排序的事件流。

Hunt 的报告格式要求"时间线"章节，此前只能让模型用 grep/sort 手搓——格式各不
相同、跨文件排序不可靠。这个工具把最常见的时间戳形态统一解析后排序：

- ISO / RFC3339：`2026-11-28T10:12:03`、`2026-11-28 10:12:03`
- syslog：`Nov 28 10:12:03`
- auditd：`msg=audit(1700000000.123:456)`

路径限制与会话工作区一致：只能读允许根目录内的文件，拒绝越界与目录。
"""
from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Any

DEFAULT_LIMIT = 300
_MAX_READ_BYTES = 32 * 1024 * 1024


class TimelineError(ValueError):
    """路径越界或参数不合法。"""


_ISO_RE = re.compile(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})")
_SYSLOG_RE = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})")
_AUDIT_RE = re.compile(r"msg=audit\((\d{9,12})(?:\.\d+)?:\d+\)")
_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def _resolve_within(root: Path, value: str) -> Path:
    candidate = Path(str(value or "").strip()).expanduser()
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        resolved = candidate.resolve()
    except OSError:
        raise TimelineError(f"路径无法解析：{value!r}") from None
    root_resolved = root.resolve()
    if root_resolved not in resolved.parents and resolved != root_resolved:
        raise TimelineError(f"路径超出允许目录（{root_resolved}）：{resolved}")
    if not resolved.exists():
        raise TimelineError(f"路径不存在：{resolved}")
    return resolved


def _parse_timestamp(line: str) -> float | None:
    match = _ISO_RE.search(line)
    if match:
        try:
            return datetime.strptime(
                f"{match.group(1)} {match.group(2)}", "%Y-%m-%d %H:%M:%S",
            ).timestamp()
        except ValueError:
            pass
    match = _AUDIT_RE.search(line)
    if match:
        return float(match.group(1))
    match = _SYSLOG_RE.search(line)
    if match and match.group(1) in _MONTHS:
        # syslog 不带年份：取当前年，跨年场景由调用方按需补充 since/until 过滤
        try:
            return datetime(
                datetime.now().year,
                _MONTHS[match.group(1)],
                int(match.group(2)),
                *[int(part) for part in match.group(3).split(":")],
            ).timestamp()
        except ValueError:
            return None
    return None


def build_timeline(
    paths: list[str],
    *,
    root: Path,
    pattern: str = "",
    since: str = "",
    until: str = "",
    limit: int = DEFAULT_LIMIT,
) -> dict[str, Any]:
    """把给定文件归一成时间线。

    Args:
        paths: 相对 root 的文件/目录列表（目录会展开一层内的普通文件）
        pattern: 只保留包含该子串的行（不区分大小写）
        since / until: ISO 时间窗，闭区间之外丢弃
        limit: 返回条数上限（按时间正序）
    """
    if not paths:
        raise TimelineError("paths 不能为空")
    needle = str(pattern or "").lower()
    since_ts = _parse_timestamp(since) if since else None
    until_ts = _parse_timestamp(until) if until else None

    files: list[Path] = []
    for item in paths:
        resolved = _resolve_within(root, item)
        if resolved.is_dir():
            files.extend(p for p in sorted(resolved.glob("*")) if p.is_file())
        elif resolved.is_file():
            files.append(resolved)

    events: list[dict[str, Any]] = []
    skipped = 0
    for path in files:
        try:
            raw = path.read_bytes()[:_MAX_READ_BYTES]
        except OSError:
            skipped += 1
            continue
        text = raw.decode("utf-8", errors="replace")
        for line_no, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            if needle and needle not in stripped.lower():
                continue
            ts = _parse_timestamp(stripped)
            if ts is None:
                continue
            if since_ts is not None and ts < since_ts:
                continue
            if until_ts is not None and ts > until_ts:
                continue
            events.append({
                "ts": ts,
                "time": datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S"),
                "source": path.name,
                "line": line_no,
                "text": stripped[:400],
            })

    events.sort(key=lambda item: item["ts"])
    truncated = len(events) > limit
    return {
        "files": [str(path) for path in files],
        "events": events[:limit],
        "total": len(events),
        "returned": min(len(events), limit),
        "truncated": truncated,
        "unreadable": skipped,
    }
