"""统一出网 HTTP 客户端工厂（携带 Lingshu UA）。

为什么需要它：`workbench_*` 里有 30+ 处 `httpx.AsyncClient(...)`，逐处手写
`headers={"User-Agent": ...}` 既啰嗦又容易漏。这里提供同名参数签名的薄包装，
调用方只需把 `httpx.AsyncClient(` 换成 `lingshu_async_client(`。

注意：**不做全局 monkeypatch**——那会影响测试 MockTransport、MCP 客户端和已经
按端点定制 UA 的平台提交（slab 的 curl 兼容串）。只替换确实出网的构造点。
"""

from __future__ import annotations

from typing import Any

import httpx

from core.version import user_agent


def lingshu_headers(extra: dict[str, str] | None = None) -> dict[str, str]:
    """合并 UA：调用方显式给的 UA 优先（平台兼容串等场景）。"""
    headers = dict(extra or {})
    headers.setdefault("User-Agent", user_agent())
    return headers


def lingshu_async_client(**kwargs: Any) -> httpx.AsyncClient:
    kwargs["headers"] = lingshu_headers(kwargs.get("headers"))
    return httpx.AsyncClient(**kwargs)


def lingshu_client(**kwargs: Any) -> httpx.Client:
    kwargs["headers"] = lingshu_headers(kwargs.get("headers"))
    return httpx.Client(**kwargs)


def lingshu_get(url: str, **kwargs: Any) -> httpx.Response:
    kwargs["headers"] = lingshu_headers(kwargs.get("headers"))
    return httpx.get(url, **kwargs)


def lingshu_post(url: str, **kwargs: Any) -> httpx.Response:
    kwargs["headers"] = lingshu_headers(kwargs.get("headers"))
    return httpx.post(url, **kwargs)
