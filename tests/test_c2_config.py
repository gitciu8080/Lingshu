"""C2 平台配置存储：加密落盘、脱敏视图与连接配置优先级。

关键不变量：
- 明文密码绝不进配置文件/接口视图；
- 界面配置优先于环境变量，``enabled=false`` 是显式关闭（环境变量不复活）；
- 密码留空保存 = 保持原密码，显式空串 = 清除。
"""
from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from Tools import C2
from core import c2_config


class _ConfigFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "c2_config.json"
        self.path_patch = patch.object(c2_config, "CONFIG_PATH", self.path)
        self.path_patch.start()
        self.env_patch = patch.dict(os.environ, {}, clear=True)
        self.env_patch.start()

    def tearDown(self) -> None:
        self.env_patch.stop()
        self.path_patch.stop()
        self.temp.cleanup()


class SettingsStoreTest(_ConfigFixture):
    def test_unconfigured_view(self) -> None:
        brief = c2_config.c2_settings_brief()
        self.assertFalse(brief["configured"])
        self.assertEqual(brief["source"], "none")
        self.assertEqual(brief["password_status"], "unset")
        self.assertIsNone(c2_config.load_c2_config())

    def test_save_encrypts_and_returns_masked_view(self) -> None:
        brief = c2_config.set_c2_settings(
            url="http://127.0.0.1:55553/api/",
            username="msf",
            password="super-secret-1234",
        )
        self.assertTrue(brief["configured"])
        self.assertTrue(brief["enabled"])
        self.assertEqual(brief["source"], "db")
        self.assertEqual(brief["password_status"], "ok")
        self.assertEqual(brief["hint"], "…1234")
        self.assertNotIn("super-secret", json.dumps(brief))

        raw = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertNotIn("super-secret-1234", self.path.read_text(encoding="utf-8"))
        self.assertIn("password_cipher", raw)
        mode = stat.S_IMODE(self.path.stat().st_mode)
        self.assertEqual(mode, 0o600)

        config = c2_config.load_c2_config()
        self.assertEqual(config["password"], "super-secret-1234")
        self.assertEqual(config["url"], "http://127.0.0.1:55553/api/")

    def test_password_none_keeps_and_empty_clears(self) -> None:
        c2_config.set_c2_settings(password="first-pass")
        c2_config.set_c2_settings(url="https://10.0.0.9:55553/api/")
        self.assertEqual(c2_config.load_c2_config()["password"], "first-pass")

        brief = c2_config.set_c2_settings(password="")
        self.assertFalse(brief["has_password"])
        self.assertEqual(brief["password_status"], "unset")

    def test_disabled_blocks_env_fallback(self) -> None:
        c2_config.set_c2_settings(password="db-pass", enabled=False)
        with patch.dict(os.environ, {"MSF_RPC_PASSWORD": "env-pass"}, clear=True):
            self.assertIsNone(
                c2_config.load_c2_config(),
                "显式关闭后环境变量不得复活通道",
            )

    def test_invalid_url_rejected(self) -> None:
        with self.assertRaises(c2_config.C2ConfigError):
            c2_config.set_c2_settings(url="127.0.0.1:55553")

    def test_env_fallback_without_db(self) -> None:
        with patch.dict(
            os.environ,
            {
                "MSF_RPC_PASSWORD": "env-pass",
                "MSF_RPC_URL": "http://127.0.0.1:55554/api/",
                "MSF_RPC_USER": "operator",
            },
            clear=True,
        ):
            brief = c2_config.c2_settings_brief()
            self.assertEqual(brief["source"], "env")
            self.assertTrue(brief["configured"])
            config = c2_config.load_c2_config()
        self.assertEqual(config["password"], "env-pass")
        self.assertEqual(config["username"], "operator")


class ToolConfigPrecedenceTest(_ConfigFixture):
    def test_db_config_wins_over_env(self) -> None:
        c2_config.set_c2_settings(
            url="http://127.0.0.1:55555/api/", username="dbuser", password="db-pass",
        )
        with patch.dict(
            os.environ,
            {"MSF_RPC_PASSWORD": "env-pass", "MSF_RPC_USER": "envuser"},
            clear=True,
        ):
            C2.reset_token_cache()
            config = C2.load_config()
        self.assertEqual(config.url, "http://127.0.0.1:55555/api/")
        self.assertEqual(config.username, "dbuser")
        self.assertEqual(config.password, "db-pass")

    def test_disabled_db_config_returns_none_for_tool(self) -> None:
        c2_config.set_c2_settings(password="db-pass", enabled=False)
        with patch.dict(os.environ, {"MSF_RPC_PASSWORD": "env-pass"}, clear=True):
            self.assertIsNone(C2.load_config())


if __name__ == "__main__":
    unittest.main()
