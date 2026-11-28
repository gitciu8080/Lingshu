"""C2（msfrpcd）平台级配置存储。

与模型/测绘密钥同一套加密源（``data/model_api.key`` 或
``LINGSHU_MODEL_CONFIG_KEY``），密文落盘 ``data/c2_config.json``（0600，
tempfile + os.replace 原子写）。明文密码只在 C2 客户端连接时解密；
接口只回 hint，绝不回明文。

优先级：DB 配置（``enabled`` 可显式关闭）→ 环境变量回退。
msfrpcd 是平台级守护进程，因此只有一份配置，不按 owner 分池。
"""
from __future__ import annotations

import json
import os
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = _PROJECT_ROOT / "data" / "c2_config.json"

DEFAULT_URL = "https://127.0.0.1:55553/api/"
DEFAULT_USERNAME = "msf"

_LOCK = threading.RLock()


class C2ConfigError(RuntimeError):
    """配置不可读写（密钥源缺失、URL 非法等）。"""


def _fernet() -> Fernet | None:
    """与 model_registry 同源的 Fernet 实例（缺失时生成密钥文件）。"""
    try:
        from core.model_registry import _fernet_key, ModelRegistryError

        try:
            return Fernet(_fernet_key(create=False))
        except (ModelRegistryError, OSError):
            return Fernet(_fernet_key(create=True))
    except Exception:  # noqa: BLE001 — 密钥源不可用时存储降级
        return None


def _load_raw() -> dict[str, Any]:
    try:
        if CONFIG_PATH.is_file():
            data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:  # noqa: BLE001 — 损坏按空处理
        pass
    return {}


def _save_raw(data: dict[str, Any]) -> None:
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = CONFIG_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, CONFIG_PATH)


def _env_config() -> dict[str, Any] | None:
    password = (
        os.getenv("LINGSHU_MSF_RPC_PASSWORD")
        or os.getenv("MSF_RPC_PASSWORD")
        or ""
    ).strip()
    if not password:
        return None
    return {
        "url": (
            os.getenv("LINGSHU_MSF_RPC_URL")
            or os.getenv("MSF_RPC_URL")
            or DEFAULT_URL
        ).strip(),
        "username": (
            os.getenv("LINGSHU_MSF_RPC_USER")
            or os.getenv("MSF_RPC_USER")
            or DEFAULT_USERNAME
        ).strip(),
        "password": password,
    }


def _hint(secret: str) -> str:
    return ("…" + secret[-4:]) if len(secret) > 4 else "…"


def _decrypt(entry: dict[str, Any]) -> str:
    cipher = str(entry.get("password_cipher") or "")
    if not cipher:
        return ""
    fernet = _fernet()
    if fernet is None:
        return ""
    try:
        return fernet.decrypt(cipher.encode("utf-8")).decode("utf-8")
    except (InvalidToken, ValueError):
        return ""


def set_c2_settings(
    *,
    url: str | None = None,
    username: str | None = None,
    password: str | None = None,
    enabled: bool | None = None,
) -> dict[str, Any]:
    """写入 C2 配置。``password=None`` 保持原密码，``""`` 清除。

    Returns:
        脱敏后的配置视图（与 ``c2_settings_brief`` 同构）。
    """
    with _LOCK:
        data = _load_raw()
        current = dict(data)
        if url is not None:
            value = str(url).strip()
            if not value.startswith(("http://", "https://")):
                raise C2ConfigError("url 必须以 http:// 或 https:// 开头")
            current["url"] = value
        if username is not None:
            current["username"] = str(username).strip() or DEFAULT_USERNAME
        if enabled is not None:
            current["enabled"] = bool(enabled)
        if password is not None:
            secret = str(password).strip()
            if secret:
                fernet = _fernet()
                if fernet is None:
                    raise C2ConfigError("Fernet 密钥源不可用（data/model_api.key 缺失且未配置环境变量）")
                current["password_cipher"] = fernet.encrypt(secret.encode("utf-8")).decode("utf-8")
                current["hint"] = _hint(secret)
            else:
                current["password_cipher"] = ""
                current["hint"] = ""
        current.setdefault("url", DEFAULT_URL)
        current.setdefault("username", DEFAULT_USERNAME)
        current.setdefault("enabled", True)
        current["updated_at"] = datetime.now().astimezone().isoformat()
        _save_raw(current)
    return c2_settings_brief()


def c2_settings_brief() -> dict[str, Any]:
    """给前端的脱敏视图（db 优先，env 回退；绝不回明文）。"""
    with _LOCK:
        data = _load_raw()
    if data:
        has_password = bool(data.get("password_cipher"))
        password_ok = bool(_decrypt(data)) if has_password else False
        return {
            "configured": has_password or bool(data.get("url")),
            "enabled": bool(data.get("enabled", True)),
            "url": str(data.get("url") or DEFAULT_URL),
            "username": str(data.get("username") or DEFAULT_USERNAME),
            "has_password": has_password,
            "password_status": (
                "ok" if password_ok else ("invalid" if has_password else "unset")
            ),
            "hint": str(data.get("hint") or ""),
            "source": "db",
            "updated_at": str(data.get("updated_at") or ""),
        }
    env = _env_config()
    if env:
        return {
            "configured": True,
            "enabled": True,
            "url": env["url"],
            "username": env["username"],
            "has_password": True,
            "password_status": "ok",
            "hint": _hint(env["password"]),
            "source": "env",
            "updated_at": "",
        }
    return {
        "configured": False,
        "enabled": False,
        "url": DEFAULT_URL,
        "username": DEFAULT_USERNAME,
        "has_password": False,
        "password_status": "unset",
        "hint": "",
        "source": "none",
        "updated_at": "",
    }


def load_c2_config() -> dict[str, Any] | None:
    """连接用配置（含明文密码）；未配置或显式关闭返回 None。

    规则：DB 有配置且 enabled=false → 显式关闭（环境变量不生效）；
    DB 密码不可解密 → 回退环境变量；无 DB → 环境变量。
    """
    with _LOCK:
        data = _load_raw()
    if data:
        if not bool(data.get("enabled", True)):
            return None
        password = _decrypt(data)
        if password:
            return {
                "url": str(data.get("url") or DEFAULT_URL),
                "username": str(data.get("username") or DEFAULT_USERNAME),
                "password": password,
            }
    return _env_config()
