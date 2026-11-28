"""YARA 规则扫描（蓝队检测工程）：只读样本、只读规则，路径受限于工作区。

给 detect/hunt 两个角色共用：
- 规则文件与扫描目标都必须落在允许的根目录内（默认会话工作区），
  拒绝绝对路径逃逸、拒绝指向系统目录。
- 只调用 `yara` CLI 做匹配，不执行样本、不写任何产物到目标目录。
- 没有 `yara` 可执行文件时返回明确的不可用说明，而不是抛异常——
  检测能力缺失要能被报告出来，不该让任务崩。

输出结构固定（规则名/标签/偏移/命中片段），便于上游拼时间线与结论。
"""
from __future__ import annotations

import asyncio
import shutil
from pathlib import Path
from typing import Any, Callable

DEFAULT_TIMEOUT = 60
# YARA 默认上限：一条样本命中过多规则时输出会爆，取前 200 条足够研判
_MAX_MATCHES = 200


class YaraError(ValueError):
    """规则或目标路径不合法。"""


def yara_available() -> bool:
    return shutil.which("yara") is not None


def _resolve_within(root: Path, value: str, *, label: str) -> Path:
    """把用户给的路径解析到 root 内；越界或不存在直接拒绝。"""
    if not str(value or "").strip():
        raise YaraError(f"{label}不能为空")
    candidate = Path(value).expanduser()
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        resolved = candidate.resolve()
    except OSError:
        raise YaraError(f"{label}无法解析：{value!r}") from None
    root_resolved = root.resolve()
    if root_resolved not in resolved.parents and resolved != root_resolved:
        raise YaraError(f"{label}超出允许目录（{root_resolved}）：{resolved}")
    if not resolved.exists():
        raise YaraError(f"{label}不存在：{resolved}")
    return resolved


def _parse_output(text: str) -> list[dict[str, Any]]:
    """解析 yara 默认输出：`rule_name [tags...] target_path`。

    带字符串命中时 yara 会缩进输出 `0x10:$a: content`，这里折叠成 matches 列表。
    """
    results: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        if not line:
            continue
        if raw_line[:1].isspace():
            if current is not None and "$" in line:
                current["strings"].append(line.strip()[:200])
            continue
        parts = line.split()
        if not parts:
            continue
        rule = parts[0]
        target = parts[-1]
        tags: list[str] = []
        for item in parts[1:-1]:
            if item != target:
                # yara 把多个标签打成一个方括号组：[malware,trojan]
                if item.startswith("[") and item.endswith("]"):
                    tags.extend(
                        tag.strip() for tag in item[1:-1].split(",") if tag.strip()
                    )
                else:
                    tags.append(item.strip("[]"))
        current = {
            "rule": rule,
            "tags": [item for item in tags if item != target],
            "target": target,
            "strings": [],
        }
        results.append(current)
        if len(results) >= _MAX_MATCHES:
            break
    return results


def rules_dir(root: Path) -> Path:
    """规则目录：<root>/rules，不存在时按需创建。"""
    target = root.resolve() / "rules"
    target.mkdir(parents=True, exist_ok=True)
    return target


_RULE_NAME_RE = __import__("re").compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


def write_rule(root: Path, name: str, content: str) -> dict[str, Any]:
    """把一条规则写进 <root>/rules/<name>.yar。

    这是 detect 角色唯一的写权限，刻意锁死：
    - 文件名只允许字母/数字/下划线/点/连字符，最长 64；
    - 只能落在 rules/ 目录下，不接受子路径或绝对路径；
    - 内容必须是含 `rule` 关键字的非空文本，且体积受限。
    """
    cleaned = str(name or "").strip()
    if cleaned.lower().endswith(".yar"):
        cleaned = cleaned[:-4]
    if not _RULE_NAME_RE.fullmatch(cleaned):
        raise YaraError(f"规则名不合法（只允许字母数字 _ . -）：{name!r}")
    body = str(content or "")
    if "rule " not in body:
        raise YaraError("规则内容缺少 `rule` 定义")
    if len(body) > 20000:
        raise YaraError("规则内容过长（上限 20000 字符）")
    directory = rules_dir(root)
    path = directory / f"{cleaned}.yar"
    if directory.resolve() not in path.resolve().parents:
        raise YaraError("规则路径越界")
    path.write_text(body, encoding="utf-8")
    return {"name": cleaned, "path": str(path), "chars": len(body)}


def list_rules(root: Path) -> list[dict[str, Any]]:
    directory = root.resolve() / "rules"
    if not directory.is_dir():
        return []
    items: list[dict[str, Any]] = []
    for path in sorted(directory.glob("*.yar")):
        try:
            items.append({
                "name": path.stem,
                "path": str(path),
                "chars": path.stat().st_size,
            })
        except OSError:
            continue
    return items


async def scan(
    rules_path: str,
    target_path: str,
    *,
    root: Path,
    timeout: int = DEFAULT_TIMEOUT,
    runner: Callable[[str, str], Any] | None = None,
) -> dict[str, Any]:
    """用 rules_path 扫描 target_path，两者都必须位于 root 内。

    Returns:
        {"available": bool, "rules": str, "target": str, "matches": [...]}
    """
    resolved_rules = _resolve_within(root, rules_path, label="规则文件")
    resolved_target = _resolve_within(root, target_path, label="扫描目标")

    if runner is not None:
        raw = runner(str(resolved_rules), str(resolved_target))
        if asyncio.iscoroutine(raw):
            raw = await raw
        return {
            "available": True,
            "rules": str(resolved_rules),
            "target": str(resolved_target),
            "matches": _parse_output(str(raw or "")),
        }

    if not yara_available():
        return {
            "available": False,
            "rules": str(resolved_rules),
            "target": str(resolved_target),
            "matches": [],
            "message": "本机未安装 yara，无法执行规则匹配（可在系统工具状态页确认）。",
        }

    proc = await asyncio.create_subprocess_exec(
        "yara", "-s", str(resolved_rules), str(resolved_target),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        return {
            "available": True,
            "rules": str(resolved_rules),
            "target": str(resolved_target),
            "matches": [],
            "message": "yara 扫描超时",
        }
    return {
        "available": True,
        "rules": str(resolved_rules),
        "target": str(resolved_target),
        "returncode": proc.returncode,
        "matches": _parse_output(stdout.decode("utf-8", errors="replace")),
        "stderr": stderr.decode("utf-8", errors="replace")[-800:],
    }
