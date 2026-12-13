"""灵枢版本单一来源。

- ``__version__``：发布常量，只在发版时改这一处；
- ``get_version()``：运行时读取，``LINGSHU_VERSION`` 环境变量优先（部署现场钉版本用）；
- ``user_agent()`` / ``user_agent_compat()``：所有出网请求的 UA 统一来源。

为什么用函数而不是模块级常量：``.env`` 的加载时序不确定（core.auth 在导入时
加载一次，core.config 在 from_env 时加载）。模块级 `os.getenv` 可能在 .env
加载前就被求值，拿到空值；函数式惰性读取规避这一点。
"""

from __future__ import annotations

import os
from pathlib import Path

__version__ = "2.5.0"

_DOTENV = Path(__file__).resolve().parent.parent / ".env"
_dotenv_loaded = False


def _ensure_dotenv() -> None:
    global _dotenv_loaded
    if _dotenv_loaded:
        return
    _dotenv_loaded = True
    try:
        from core.config import _load_dotenv

        _load_dotenv(_DOTENV)  # 不覆盖已存在的 OS env，天然实现「env > .env > 常量」
    except Exception:  # noqa: BLE001 — 版本读取绝不能因为 .env 故障而失败
        pass


def get_version() -> str:
    """返回产品版本：`LINGSHU_VERSION` 覆盖 > 代码常量。"""
    _ensure_dotenv()
    return os.getenv("LINGSHU_VERSION", "").strip() or __version__


def user_agent(product: str = "Lingshu") -> str:
    """标准 UA：`Lingshu/<version>`。"""
    return f"{product}/{get_version()}"


def user_agent_compat(compat: str, product: str = "Lingshu") -> str:
    """兼容 UA：`Lingshu/<version> <compat>`。

    某些平台按 UA 做 WAF（如 slab 只放行 curl）、公开源按 UA 反爬（NVD/Cloudflare）。
    这类端点要保留原兼容串的**子串**，同时带上灵枢标识。
    """
    return f"{product}/{get_version()} {compat}".strip()
