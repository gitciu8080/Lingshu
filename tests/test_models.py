"""模型注册与工厂（合并自 6 个历史测试文件）。

本文件由分批测试整合生成：各组用例保持原样，仅合并 import 与顶层命名，
重名符号以 `<来源模块>__<原名>` 前缀区分。
"""
from __future__ import annotations

from LLM.model import (
    DeepSeekResponsesModel,
    VISION_MODEL,
    resolve_thinking_intensity,
)
from LLM.model import DeepSeekResponsesModel, GatewayChatModel, create_model
from PIL import Image
from Tools.Vision import create_vision_analysis_tool
from agentscope.credential import OpenAICredential
from agentscope.message import DataBlock, TextBlock, URLSource, UserMsg
from agentscope.model import ChatResponse
from core import auth
from core import model_bindings as mb
from core import model_registry as registry
from core.config import RuntimeConfig
from core.model_bindings import (
    AGENT_MODEL_ROLES,
    clear_agent_model_binding,
    get_agent_model_bindings,
    resolve_role_models,
    set_agent_model_binding,
)
from core.model_registry import (
    ModelRegistryError,
    _UNSET,
    active_llm_providers,
    create_llm_provider,
    delete_llm_provider,
    list_llm_providers,
    load_runtime_overrides,
    update_llm_provider,
)
from core.providers import (
    PROVIDER_CATALOG,
    clamp_reasoning_effort,
    get_provider_spec,
    native_tool_wire_payloads,
    resolve_provider_thinking,
)
from core.version import user_agent
from cryptography.fernet import Fernet
from pathlib import Path
from pydantic import SecretStr
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from unittest.mock import MagicMock, patch
from unittest.mock import patch
import json
import os
import tempfile
import unittest


# ── 来源: test_model_management.py — 大模型管理系统回归测试（v2：供应商 → 模型列表 → 每模型超参数）。 ──
#    
#    移植自 Docker 版同名 pytest 套件，存储层为本地 JSON 注册表
#    （Fernet 加密 + 原子写），测试通过 patch 路径实现相互隔离。

def _provider_payload(
    name: str,
    provider: str,
    model: str,
    *,
    api_style: str = "chat_completions",
    gateway_mode: str = "base_url",
    enabled: bool = True,
    tools: list[str] | None = None,
    vision: bool = False,
    settings: dict | None = None,
) -> dict[str, object]:
    entry: dict[str, object] = {
        "name": model, "enabled": True, "vision": vision,
    }
    if settings is not None:
        entry["settings"] = settings
    return {
        "name": name,
        "provider": provider,
        "api_style": api_style,
        "base_url": "https://example.invalid/v1",
        "gateway_mode": gateway_mode,
        "enabled_tools": tools or [],
        "enabled": enabled,
        "api_key": "sk-test",
        "models": [entry],
    }

class RegistryIsolationMixin:
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self._patches = [
            patch.object(registry, "LEGACY_DB_PATH", root / "users.db"),
            patch.object(registry, "REGISTRY_PATH", root / "model_api_configs.json"),
            patch.object(registry, "KEY_PATH", root / "model_api.key"),
            patch.dict(os.environ, {"LINGSHU_MODEL_CONFIG_KEY": ""}),
        ]
        for item in self._patches:
            item.start()
        registry.init_model_registry()

    def tearDown(self) -> None:
        for item in reversed(self._patches):
            item.stop()
        self.temp.cleanup()

class ProviderCRUDTest(RegistryIsolationMixin, unittest.TestCase):
    # ── 供应商 CRUD 与 runtime key ──

    def test_same_provider_multiple_vendors_can_be_enabled_together(self) -> None:
        """同一 provider（官方/中转）的多条配置可同时启用，runtime key 用 ::id 区分。"""
        official = registry.create_llm_provider(
            _provider_payload(
                "DeepSeek官方", "deepseek", "deepseek-v4-flash", api_style="responses",
            ),
            actor_id=1,
        )
        relay = registry.create_llm_provider(
            _provider_payload(
                "DeepSeek中转", "deepseek", "deepseek-v4-flash",
                api_style="chat_completions", gateway_mode="full_endpoint",
            ),
            actor_id=1,
        )
        providers = registry.active_llm_providers(usable_only=True)
        self.assertEqual(
            {item["runtime_key"] for item in providers},
            {f"deepseek::{official['id']}", f"deepseek::{relay['id']}"},
        )
        runtime = registry.load_runtime_overrides()
        custom = runtime["custom_llm_configs"]
        self.assertEqual(
            set(custom),
            {f"deepseek::{official['id']}", f"deepseek::{relay['id']}"},
        )
        self.assertEqual(custom[f"deepseek::{official['id']}"]["api_style"], "responses")
        self.assertEqual(custom[f"deepseek::{relay['id']}"]["gateway_mode"], "full_endpoint")

    def test_unique_provider_uses_plain_runtime_key(self) -> None:
        registry.create_llm_provider(
            _provider_payload("VendorA", "openai", "model-x", api_style="responses"),
            actor_id=1,
        )
        registry.create_llm_provider(
            _provider_payload("VendorB", "moonshot", "model-x"), actor_id=1,
        )
        providers = registry.active_llm_providers(usable_only=True)
        self.assertEqual({item["runtime_key"] for item in providers}, {"openai", "moonshot"})
        vendor_a = next(item for item in providers if item["runtime_key"] == "openai")
        self.assertEqual(vendor_a["models"], ["model-x"])

    def test_unknown_provider_rejected(self) -> None:
        with self.assertRaisesRegex(registry.ModelRegistryError, "不支持的供应商"):
            registry.create_llm_provider(
                _provider_payload("Bad", "not-a-catalog-key", "model-x"), actor_id=1,
            )

    def test_duplicate_name_rejected(self) -> None:
        registry.create_llm_provider(
            _provider_payload("同名", "openai", "model-x"), actor_id=1,
        )
        with self.assertRaisesRegex(registry.ModelRegistryError, "已存在"):
            registry.create_llm_provider(
                _provider_payload("同名", "moonshot", "model-y"), actor_id=1,
            )

    def test_update_filters_unsupported_native_tools(self) -> None:
        """协议/供应商变化时，剔除当前组合不再支持的原生工具。"""
        created = registry.create_llm_provider(
            _provider_payload("带工具", "deepseek", "m", api_style="responses",
                              tools=["web_search"]),
            actor_id=1,
        )
        self.assertEqual(created["enabled_tools"], ["web_search"])
        # moonshot 无原生工具目录 → 更新后工具被剔除
        updated = registry.update_llm_provider(created["id"], _provider_payload(
            "带工具", "moonshot", "m",
        ), 1)
        self.assertEqual(updated["enabled_tools"], [])

    def test_api_key_never_leaks_in_list(self) -> None:
        created = registry.create_llm_provider(
            _provider_payload("泄密检查", "openai", "model-x", api_style="responses"),
            actor_id=1,
        )
        self.assertNotIn("api_key_ciphertext", created)
        self.assertNotIn("sk-test", json.dumps(created))
        listed = registry.list_llm_providers()
        self.assertNotIn("sk-test", json.dumps(listed))

class ProviderModelTest(RegistryIsolationMixin, unittest.TestCase):
    # ── 模型列表 CRUD 与超参数 ──

    def test_provider_model_crud(self) -> None:
        created = registry.create_llm_provider(
            _provider_payload(
                "Multi", "deepseek", "deepseek-v4-flash", api_style="responses",
            ),
            actor_id=1,
        )
        pid = created["id"]
        registry.add_provider_model(
            pid,
            {"name": "deepseek-v4-pro", "vision": False,
             "settings": {"temperature": 0.3, "max_tokens": 8192}},
            actor_id=1,
        )
        registry.add_provider_model(
            pid, {"name": "deepseek-v4-flash-vision-exp", "vision": True}, actor_id=1,
        )
        providers = registry.active_llm_providers(usable_only=True)
        entry = providers[0]
        self.assertEqual(entry["models"], [
            "deepseek-v4-flash", "deepseek-v4-pro", "deepseek-v4-flash-vision-exp",
        ])
        self.assertEqual(entry["model_name"], "deepseek-v4-flash")
        self.assertEqual(entry["vision_model"], "deepseek-v4-flash-vision-exp")
        by_name = {m["name"]: m for m in entry["models_detail"]}
        self.assertEqual(by_name["deepseek-v4-pro"]["settings"]["temperature"], 0.3)
        self.assertEqual(by_name["deepseek-v4-pro"]["settings"]["max_tokens"], 8192)

        # 更新超参数，然后删除默认模型 → 默认顺延
        registry.update_provider_model(
            pid, "deepseek-v4-pro",
            {"settings": {"temperature": 0.9, "top_k": None}}, actor_id=1,
        )
        registry.delete_provider_model(pid, "deepseek-v4-flash", actor_id=1)
        entry = registry.active_llm_providers(usable_only=True)[0]
        self.assertEqual(entry["model_name"], "deepseek-v4-pro")
        self.assertNotIn("deepseek-v4-flash", entry["models"])

    def test_duplicate_model_rejected(self) -> None:
        created = registry.create_llm_provider(
            _provider_payload("Dup", "deepseek", "deepseek-v4-flash", api_style="responses"),
            actor_id=1,
        )
        with self.assertRaisesRegex(registry.ModelRegistryError, "已存在"):
            registry.add_provider_model(
                created["id"], {"name": "deepseek-v4-flash"}, actor_id=1,
            )

    def test_model_settings_validation(self) -> None:
        created = registry.create_llm_provider(
            _provider_payload("Vnd", "dashscope", "qwen3-max"), actor_id=1,
        )
        with self.assertRaisesRegex(registry.ModelRegistryError, "temperature"):
            registry.add_provider_model(
                created["id"], {"name": "bad", "settings": {"temperature": 5}}, actor_id=1,
            )
        with self.assertRaises(registry.ModelRegistryError):
            registry.add_provider_model(created["id"], {"name": "a\nb"}, actor_id=1)

class ProbeModelsTest(RegistryIsolationMixin, unittest.TestCase):
    # ── /models 探测：协议分发与响应解析（mock HTTP 层） ──

    def _mock_response(self, payload: object) -> MagicMock:
        response = MagicMock()
        response.json.return_value = payload
        response.raise_for_status.return_value = None
        return response

    def test_openai_compatible_probe(self) -> None:
        with patch.object(registry.httpx, "get", return_value=self._mock_response(
            {"data": [{"id": "model-a"}, {"id": "model-b"}]},
        )) as mock_get:
            result = registry.fetch_provider_models("openai", "https://gw.example/v1", "sk-x")
        self.assertEqual(result["models"], ["model-a", "model-b"])
        self.assertEqual(mock_get.call_args.args[0], "https://gw.example/v1/models")
        self.assertEqual(
            mock_get.call_args.kwargs["headers"],
            {"Authorization": "Bearer sk-x", "User-Agent": user_agent()},
        )

    def test_ollama_probe_uses_default_host_and_tags(self) -> None:
        with patch.object(registry.httpx, "get", return_value=self._mock_response(
            {"models": [{"name": "qwen3:32b"}]},
        )) as mock_get:
            result = registry.fetch_provider_models("ollama", "", "")
        self.assertEqual(result["models"], ["qwen3:32b"])
        self.assertEqual(mock_get.call_args.args[0], "http://127.0.0.1:11434/api/tags")

    def test_anthropic_probe_headers(self) -> None:
        with patch.object(registry.httpx, "get", return_value=self._mock_response(
            {"data": [{"id": "claude-x"}]},
        )) as mock_get:
            result = registry.fetch_provider_models(
                "anthropic", "https://api.anthropic.com", "sk-ant",
            )
        self.assertEqual(result["models"], ["claude-x"])
        self.assertEqual(mock_get.call_args.args[0], "https://api.anthropic.com/v1/models")
        self.assertEqual(
            mock_get.call_args.kwargs["headers"],
            {
                "x-api-key": "sk-ant",
                "anthropic-version": "2023-06-01",
                "User-Agent": user_agent(),
            },
        )

    def test_gemini_probe_filters_non_generate_models(self) -> None:
        with patch.object(registry.httpx, "get", return_value=self._mock_response(
            {"models": [
                {"name": "models/gemini-a", "supportedGenerationMethods": ["generateContent"]},
                {"name": "models/embed-b", "supportedGenerationMethods": ["embedContent"]},
            ]},
        )) as mock_get:
            result = registry.fetch_provider_models("gemini", "", "g-key")
        self.assertEqual(result["models"], ["gemini-a"])
        self.assertEqual(mock_get.call_args.kwargs["params"], {"key": "g-key"})

    def test_probe_http_error_wrapped(self) -> None:
        response = MagicMock()
        response.raise_for_status.side_effect = registry.httpx.HTTPStatusError(
            "500", request=MagicMock(), response=MagicMock(status_code=500),
        )
        with patch.object(registry.httpx, "get", return_value=response):
            with self.assertRaisesRegex(registry.ModelRegistryError, "模型列表拉取失败"):
                registry.fetch_provider_models("openai", "https://gw.example/v1", "sk-x")

class MigrationTest(RegistryIsolationMixin, unittest.TestCase):
    # ── v1 → v2 迁移 ──

    def test_v1_registry_auto_migrates_with_backup(self) -> None:
        v1 = {
            "version": 1, "next_id": 2, "audit": [],
            "configs": [
                {
                    "id": 1, "name": "中转配置", "category": "llm",
                    "provider": "zhipu1", "api_style": "responses",
                    "base_url": "https://gw.example/v1", "gateway_mode": "base_url",
                    "native_tools": [], "models": ["glm-5.3"],
                    "vision_models": ["glm-5.3"],
                    "enabled": True, "api_key_ciphertext": "", "api_key_hint": "",
                    "settings": {},
                },
            ],
        }
        registry.REGISTRY_PATH.write_text(json.dumps(v1), encoding="utf-8")
        registry.init_model_registry()
        providers = registry.list_llm_providers()
        # 目录外的 provider 键（zhipu1）映射为 openai-compatible
        self.assertEqual(providers[0]["provider"], "openai-compatible")
        self.assertEqual(providers[0]["enabled_models"], ["glm-5.3"])
        detail = providers[0]["models"][0]
        self.assertTrue(detail["vision"])
        self.assertTrue(
            list(registry.REGISTRY_PATH.parent.glob("model_api_configs.v1-*.bak.json")),
        )
        # 迁移后再读取：结构已是 v2，不再重复迁移
        data = json.loads(registry.REGISTRY_PATH.read_text(encoding="utf-8"))
        self.assertEqual(data["version"], 2)

class EmbeddingTest(RegistryIsolationMixin, unittest.TestCase):
    # ── 嵌入模型：全局单条启用 ──

    @staticmethod
    def _embedding(name: str, *, enabled: bool = True) -> dict:
        return {
            "name": name, "category": "embedding", "provider": "emb-p",
            "api_style": "embeddings", "base_url": "https://emb.example/v1",
            "model_name": f"{name}-model", "dimensions": 128,
            "pass_dimensions": True, "enabled": enabled, "api_key": "sk-emb",
            "settings": {},
        }

    def test_only_one_embedding_enabled(self) -> None:
        first = registry.create_embedding_config(self._embedding("EmbA"), 1)
        self.assertTrue(first["enabled"])
        second = registry.create_embedding_config(self._embedding("EmbB"), 1)
        self.assertTrue(second["enabled"])
        states = {c["name"]: c["enabled"] for c in registry.list_embedding_configs()}
        self.assertFalse(states["EmbA"])
        self.assertTrue(states["EmbB"])

    def test_embedding_runtime_overrides(self) -> None:
        registry.create_embedding_config(self._embedding("EmbA"), 1)
        overrides = registry.load_runtime_overrides()
        self.assertEqual(overrides["embedding_model"], "EmbA-model")
        self.assertEqual(overrides["embedding_dimensions"], 128)
        self.assertEqual(overrides["embedding_api_key"], "sk-emb")

class FactoryDispatchTest(RegistryIsolationMixin, unittest.TestCase):
    # ── 注册表 → 模型工厂端到端（驱动分发） ──

    @staticmethod
    def _unwrap(model):
        """多 profile 池下 create_model 返回熔断链包装器——解出驱动实例。"""
        from LLM.failover import FailoverChatModel
        if isinstance(model, FailoverChatModel):
            return model._active()
        return model

    def test_responses_and_native_drivers(self) -> None:
        registry.create_llm_provider(_provider_payload(
            "DeepSeek官方", "deepseek", "deepseek-v4-flash", api_style="responses",
        ), actor_id=1)
        registry.create_llm_provider(_provider_payload(
            "Claude", "anthropic", "claude-sonnet-4-6", api_style="anthropic",
        ), actor_id=1)
        overrides = registry.load_runtime_overrides()
        runtime = RuntimeConfig(custom_llm_configs=overrides.get("custom_llm_configs", {}))
        self.assertIsInstance(
            self._unwrap(create_model(provider="deepseek", config=runtime)),
            DeepSeekResponsesModel,
        )
        model = self._unwrap(create_model(provider="anthropic", config=runtime))
        # 出厂实例默认带 Token 用量统计钩子（LLM/model.py 动态子类），
        # 驱动类型用基类断言而非类名字符串。
        self.assertEqual(
            type(model).__name__.removeprefix("_UsageTracked"),
            "AnthropicChatModel",
        )
        self.assertTrue(hasattr(model, "_lingshu_usage_meta"))

    def test_chat_gateway_with_zhipu_thinking(self) -> None:
        registry.create_llm_provider(_provider_payload(
            "智谱", "zhipu", "glm-5.3", api_style="chat_completions",
        ), actor_id=1)
        overrides = registry.load_runtime_overrides()
        runtime = RuntimeConfig(custom_llm_configs=overrides.get("custom_llm_configs", {}))
        model = self._unwrap(create_model(provider="zhipu", model="glm-5.3", config=runtime))
        self.assertIsInstance(model, GatewayChatModel)
        self.assertEqual(model.thinking_style, "zhipu")


# ── 来源: test_model_factory_v2.py — 模型工厂 v2 回归测试：供应商目录驱动 + provider::配置ID + 密钥状态。 ──
#    
#    覆盖：
#    - core/providers.py：reasoning_effort 收敛、原生工具线协议、思考风格映射；
#    - core/model_registry.py：models 列表（含旧条目派生）、同一供应商多条
#      启用（runtime_key=provider::配置ID）、api_key_status=invalid 跳过；
#    - LLM.model.create_model：统一入口按目录分发 Responses / Chat 驱动、
#      full_endpoint 网关、智谱思考线协议。

_FACTORY_CASES = ("deepseek", "zhipu", "openai-compatible")

class ProvidersCatalogTest(unittest.TestCase):
    def test_specs_have_required_fields(self) -> None:
        for key, spec in PROVIDER_CATALOG.items():
            self.assertEqual(spec["key"], key)
            self.assertTrue(spec["api_styles"])
            self.assertIn(spec["default_api_style"], spec["api_styles"])
            self.assertIn(spec["thinking_style"], {"zhipu", "effort", "none"})

    def test_clamp_reasoning_effort_by_provider(self) -> None:
        zhipu = get_provider_spec("zhipu")
        self.assertIsNone(clamp_reasoning_effort(zhipu, "high"))
        deepseek = get_provider_spec("deepseek")
        self.assertEqual(clamp_reasoning_effort(deepseek, "max"), "max")
        # chat 协议仅 high/max，由工厂层再做二次收敛
        self.assertEqual(clamp_reasoning_effort(deepseek, "low"), "low")
        unknown = {"key": "x", "reasoning_efforts": ("high", "max")}
        self.assertEqual(clamp_reasoning_effort(unknown, "low"), "high")

    def test_thinking_style_mapping(self) -> None:
        zhipu = get_provider_spec("zhipu")
        self.assertEqual(resolve_provider_thinking(zhipu, "off"), (False, None))
        think, effort = resolve_provider_thinking(zhipu, "high")
        self.assertTrue(think)
        self.assertIsNone(effort)  # 智谱思考开关经 thinking.type 下发
        deepseek = get_provider_spec("deepseek")
        self.assertEqual(resolve_provider_thinking(deepseek, "off"), (False, None))
        self.assertEqual(resolve_provider_thinking(deepseek, "medium"), (True, "medium"))

    def test_native_tool_wire_protocols(self) -> None:
        deepseek = get_provider_spec("deepseek")
        tools, extra = native_tool_wire_payloads(deepseek, "responses", ["web_search"])
        self.assertEqual(tools, [{"type": "web_search"}])
        self.assertEqual(extra, {})
        zhipu = get_provider_spec("zhipu")
        tools, extra = native_tool_wire_payloads(zhipu, "chat_completions", ["web_search"])
        self.assertEqual(tools[0]["type"], "web_search")
        self.assertIn("web_search", tools[0])
        self.assertEqual(extra, {})
        dashscope = get_provider_spec("dashscope")
        tools, extra = native_tool_wire_payloads(dashscope, "chat_completions", ["web_search"])
        self.assertEqual(tools, [])
        self.assertEqual(extra, {"enable_search": True})

class RegistryV2Test(unittest.TestCase):
    """v2 供应商注册表回归：CRUD、runtime key、密钥状态与 v1 迁移。"""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.db_patch = patch.object(registry, "LEGACY_DB_PATH", root / "users.db")
        self.path_patch = patch.object(registry, "REGISTRY_PATH", root / "model_api_configs.json")
        self.key_patch = patch.object(registry, "KEY_PATH", root / "model_api.key")
        self.env_patch = patch.dict(os.environ, {"LINGSHU_MODEL_CONFIG_KEY": ""})
        self.db_patch.start()
        self.path_patch.start()
        self.key_patch.start()
        self.env_patch.start()
        registry.init_model_registry()

    def tearDown(self) -> None:
        self.env_patch.stop()
        self.key_patch.stop()
        self.path_patch.stop()
        self.db_patch.stop()
        self.temp.cleanup()

    @staticmethod
    def llm(name: str, key: str, *, provider: str = "deepseek", enabled: bool = True,
            api_style: str = "chat_completions",
            models: list[str] | None = None) -> dict:
        models = models or ["model-a", "model-b"]
        return {
            "name": name, "provider": provider, "api_style": api_style,
            "base_url": "https://models.example/v1", "api_key": key,
            "gateway_mode": "base_url", "enabled_tools": [],
            "enabled": enabled,
            "models": [
                {"name": name_, "enabled": True, "vision": False, "settings": {}}
                for name_ in models
            ],
        }

    def test_multiple_enabled_configs_get_runtime_keys(self) -> None:
        first = registry.create_llm_provider(self.llm("主配置", "key-one"), 1)
        second = registry.create_llm_provider(self.llm("备用配置", "key-two"), 1)
        active = {item["name"]: item for item in registry.active_llm_providers()}
        # 同一供应商多条启用：runtime_key 为 provider::配置ID
        self.assertEqual(active["主配置"]["runtime_key"], f"deepseek::{first['id']}")
        self.assertEqual(active["备用配置"]["runtime_key"], f"deepseek::{second['id']}")

    def test_single_enabled_config_keeps_plain_provider_key(self) -> None:
        registry.create_llm_provider(self.llm("唯一配置", "key-one"), 1)
        active = registry.active_llm_providers()
        self.assertEqual(len(active), 1)
        self.assertEqual(active[0]["runtime_key"], "deepseek")

    def test_provider_model_crud_and_runtime_view(self) -> None:
        created = registry.create_llm_provider(self.llm(
            "列表配置", "key", provider="zhipu", api_style="chat_completions",
            models=["glm-5.3", "glm-4.7"],
        ), 1)
        self.assertEqual([m["name"] for m in created["models"]], ["glm-5.3", "glm-4.7"])
        # 列表响应永不包含密文
        self.assertNotIn("api_key_ciphertext", created)

        registry.add_provider_model(created["id"], {"name": "glm-4.6"}, 1)
        registry.update_provider_model(
            created["id"], "glm-4.6",
            {"vision": True, "settings": {"temperature": 0.3}}, 1,
        )
        active = registry.active_llm_providers(usable_only=True)[0]
        self.assertEqual(active["vision_model"], "glm-4.6")
        by_name = {m["name"]: m for m in active["models_detail"]}
        self.assertEqual(by_name["glm-4.6"]["settings"]["temperature"], 0.3)

        registry.delete_provider_model(created["id"], "glm-5.3", 1)
        active = registry.active_llm_providers()[0]
        self.assertNotIn("glm-5.3", active["models"])
        self.assertEqual(active["model_name"], "glm-4.7")

    def test_api_key_status_roundtrip(self) -> None:
        created = registry.create_llm_provider(self.llm("有密钥", "secret-1234"), 1)
        self.assertEqual(created["api_key_status"], "ok")
        cleared = registry.update_llm_provider(created["id"], {
            **self.llm("有密钥", ""), "clear_api_key": True,
        }, 1)
        self.assertEqual(cleared["api_key_status"], "unset")
        # 加密密钥轮换 → invalid
        with patch.object(registry, "_fernet_key", side_effect=registry.ModelRegistryError("无效")):
            self.assertEqual(registry._api_key_status("ciphertext"), "invalid")

    def test_invalid_config_skipped_in_overrides(self) -> None:
        first = registry.create_llm_provider(self.llm("主配置", "key-one"), 1)
        broken = registry.create_llm_provider(self.llm("坏配置", "key-two"), 1)
        # 模拟加密密钥丢失：仅坏配置的密文解密失败
        original = registry._decrypt
        broken_ciphertext = next(
            item["api_key_ciphertext"] for item in registry._read_unlocked()["providers"]
            if int(item["id"]) == broken["id"]
        )

        def _selective_decrypt(ciphertext):
            if ciphertext == broken_ciphertext:
                raise registry.ModelRegistryError("密钥失效")
            return original(ciphertext)

        with patch.object(registry, "_decrypt", side_effect=_selective_decrypt):
            overrides = registry.load_runtime_overrides()
        custom = overrides.get("custom_llm_configs", {})
        self.assertNotIn(f"deepseek::{broken['id']}", custom)
        # 坏配置被隔离后，唯一有效配置以 plain provider 键注册
        self.assertIn("deepseek", custom)
        self.assertNotIn("deepseek::", " ".join(custom))
        # 内置全局字段仍由首条有效配置填充
        self.assertEqual(overrides["deepseek_api_key"], "key-one")

    def test_v1_registry_auto_migrates(self) -> None:
        v1 = {
            "version": 1, "next_id": 3, "audit": [],
            "configs": [
                {
                    "id": 1, "name": "DeepSeek官方", "category": "llm",
                    "provider": "deepseek", "api_style": "responses",
                    "base_url": "https://api.deepseek.com", "gateway_mode": "base_url",
                    "native_tools": ["web_search"], "model_name": "deepseek-v4-flash",
                    "model_min": "deepseek-v4-pro", "vision_model": "deepseek-vision",
                    "enabled": True, "api_key_ciphertext": "", "api_key_hint": "",
                    "settings": {"temperature": 0.5},
                },
                {
                    "id": 2, "name": "EmbA", "category": "embedding",
                    "provider": "emb-a", "api_style": "embeddings",
                    "base_url": "https://a.invalid", "model_name": "emb-a-model",
                    "dimensions": 128, "enabled": True,
                    "api_key_ciphertext": "", "api_key_hint": "",
                    "settings": {},
                },
            ],
        }
        import json
        registry.REGISTRY_PATH.write_text(json.dumps(v1), encoding="utf-8")
        registry.init_model_registry()
        providers = registry.list_llm_providers()
        self.assertEqual(len(providers), 1)
        self.assertEqual(providers[0]["enabled_tools"], ["web_search"])
        self.assertEqual(providers[0]["enabled_models"], [
            "deepseek-v4-flash", "deepseek-v4-pro", "deepseek-vision",
        ])
        embeddings = registry.list_embedding_configs()
        self.assertEqual(len(embeddings), 1)
        self.assertEqual(embeddings[0]["model_name"], "emb-a-model")
        # v1 原文件备份保留
        backups = list(Path(str(registry.REGISTRY_PATH) + "*.bak.json").parent.glob(
            "model_api_configs.v1-*.bak.json",
        ))
        self.assertTrue(backups)

    def test_builtin_env_fallback_entry(self) -> None:
        runtime = RuntimeConfig(
            deepseek_api_key="env-key", deepseek_base_url="https://api.deepseek.com",
            deepseek_responses_models=("deepseek-v4-flash",),
            custom_llm_configs={},
        )
        entry = runtime.resolve_llm_entry("deepseek")
        self.assertIsNotNone(entry)
        self.assertEqual(entry["api_key"], "env-key")
        self.assertEqual(entry["api_style"], "responses")
        self.assertIn("deepseek-v4-flash", entry["models"])

    def test_provider_id_key_resolves_entry(self) -> None:
        entry = {"id": 7, "name": "x", "provider": "zhipu", "api_style": "chat_completions",
                 "base_url": "https://x/v1", "api_key": "k", "gateway_mode": "base_url",
                 "native_tools": [], "settings": {}, "models": ["glm-5.3"]}
        runtime = RuntimeConfig(custom_llm_configs={"zhipu::7": entry})
        resolved = runtime.resolve_llm_entry("zhipu::7")
        self.assertEqual(resolved["api_key"], "k")
        self.assertEqual(runtime.get_api_key("zhipu::7"), "k")
        self.assertEqual(runtime.get_base_url("zhipu::7"), "https://x/v1")

class CreateModelDispatchTest(unittest.TestCase):
    @staticmethod
    def _entry(provider: str = "zhipu", api_style: str = "chat_completions",
               gateway_mode: str = "base_url", models: list[str] | None = None,
               native_tools: list[str] | None = None) -> dict:
        return {
            "id": 1, "name": "测试配置", "provider": provider,
            "api_style": api_style, "base_url": "https://gw.example/v1",
            "api_key": "test-key", "gateway_mode": gateway_mode,
            "native_tools": native_tools or [],
            "settings": {"temperature": 0.4},
            "models": models or ["glm-5.3", "glm-4.7"],
            "model_name": (models or ["glm-5.3"])[0],
        }

    def test_chat_provider_uses_gateway_chat_model(self) -> None:
        from LLM.model import GatewayChatModel

        runtime = RuntimeConfig(custom_llm_configs={"zhipu": self._entry()})
        model = create_model_helper(runtime, "zhipu", "glm-4.7")
        self.assertIsInstance(model, GatewayChatModel)
        self.assertEqual(model.model, "glm-4.7")
        self.assertEqual(model.gateway_mode, "base_url")
        self.assertEqual(model.thinking_style, "zhipu")

    def test_chat_full_endpoint_and_native_tools(self) -> None:
        from LLM.model import GatewayChatModel

        runtime = RuntimeConfig(custom_llm_configs={"zhipu": self._entry(
            gateway_mode="full_endpoint", native_tools=["web_search"],
        )})
        model = create_model_helper(runtime, "zhipu", None)
        self.assertEqual(model.gateway_mode, "full_endpoint")
        self.assertEqual(model.model, "glm-5.3")  # 默认取首个模型
        self.assertEqual(model.native_tools, [{"type": "web_search", "web_search": {
            "enable": True, "search_engine": "search_pro",
            "search_result": True, "count": 10, "content_size": "medium",
        }}])

    def test_responses_provider_uses_responses_driver(self) -> None:
        from LLM.model import DeepSeekResponsesModel

        runtime = RuntimeConfig(custom_llm_configs={"deepseek": self._entry(
            provider="deepseek", api_style="responses",
            models=["deepseek-v4-flash", "deepseek-v4-pro"],
        )})
        model = create_model_helper(runtime, "deepseek", None)
        self.assertIsInstance(model, DeepSeekResponsesModel)
        self.assertEqual(model.model, "deepseek-v4-flash")
        self.assertEqual(model.reasoning_wire_format, "responses")

    def test_chat_thinking_intensity_maps_to_effort(self) -> None:
        from LLM.model import GatewayChatModel

        runtime = RuntimeConfig(custom_llm_configs={"openai-compatible": self._entry(
            provider="openai-compatible",
            models=["demo-model"],
        )})
        model = create_model_helper(runtime, "openai-compatible", "demo-model", intensity="high")
        self.assertIsInstance(model, GatewayChatModel)
        self.assertEqual(model.parameters.reasoning_effort, "high")
        low = create_model_helper(runtime, "openai-compatible", "demo-model", intensity="off")
        self.assertFalse(low.parameters.thinking_enable)
        self.assertIsNone(low.parameters.reasoning_effort)

def create_model_helper(runtime: RuntimeConfig, provider: str, model: str | None,
                        intensity: str = "medium"):
    from LLM.model import create_model

    return create_model(
        provider=provider, model=model, thinking_intensity=intensity, config=runtime,
    )


# ── 来源: test_model_registry_resilience.py — Superadmin 模型注册表密钥恢复回归测试（本地 JSON 存储）。 ──
#    
#    移植自 Docker 版同名 pytest 套件（原针对 PostgreSQL + 密钥轮换场景）：
#    加密密钥文件丢失/轮换后，旧密文标记 invalid 且运行时隔离该配置；
#    重新填写 API Key 保存后即恢复。

def _payload(name: str, provider: str, key: str) -> dict[str, object]:
    return {
        "name": name,
        "provider": provider,
        "api_style": "chat_completions",
        "base_url": "https://example.invalid/v1",
        "gateway_mode": "base_url",
        "enabled": True,
        "enabled_tools": [],
        "api_key": key,
        "models": [{"name": "example-model", "enabled": True, "vision": False}],
    }

class RegistryKeyRecoveryTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self._patches = [
            patch.object(registry, "LEGACY_DB_PATH", root / "users.db"),
            patch.object(registry, "REGISTRY_PATH", root / "model_api_configs.json"),
            patch.object(registry, "KEY_PATH", root / "model_api.key"),
            patch.dict(os.environ, {"LINGSHU_MODEL_CONFIG_KEY": ""}),
        ]
        for item in self._patches:
            item.start()
        self.key_path = root / "model_api.key"
        registry.init_model_registry()

    def tearDown(self) -> None:
        for item in reversed(self._patches):
            item.stop()
        self.temp.cleanup()

    def test_key_rotation_marks_invalid_and_recovery_works(self) -> None:
        created = registry.create_llm_provider(
            _payload("轮换配置", "openai", "sk-original"), actor_id=1,
        )
        self.assertEqual(created["api_key_status"], "ok")

        # 模拟加密密钥文件被删除后重建（轮换）：旧密文无法解密。
        self.key_path.unlink()
        rotated = Fernet.generate_key()
        fd = os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, rotated + b"\n")
        finally:
            os.close(fd)

        listed = {item["id"]: item for item in registry.list_llm_providers()}
        self.assertEqual(listed[created["id"]]["api_key_status"], "invalid")
        # 运行时视图（usable_only）隔离该配置；带密钥视图直接跳过。
        self.assertEqual(registry.active_llm_providers(usable_only=True), [])
        overrides = registry.load_runtime_overrides()
        self.assertNotIn("custom_llm_configs", overrides)

        # 重新填写 API Key 保存 → 用当前密钥重新加密，配置恢复。
        recovered = registry.update_llm_provider(
            created["id"], _payload("轮换配置", "openai", "sk-new-key"), actor_id=1,
        )
        self.assertEqual(recovered["api_key_status"], "ok")
        active = registry.active_llm_providers(usable_only=True)
        self.assertEqual([item["runtime_key"] for item in active], ["openai"])
        overrides = registry.load_runtime_overrides()
        self.assertEqual(
            overrides["custom_llm_configs"]["openai"]["api_key"], "sk-new-key",
        )

    def test_clear_api_key_marks_unset(self) -> None:
        created = registry.create_llm_provider(
            _payload("清除检查", "openai", "sk-clear-me"), actor_id=1,
        )
        cleared = registry.update_llm_provider(created["id"], {
            **_payload("清除检查", "openai", ""), "clear_api_key": True,
        }, 1)
        self.assertEqual(cleared["api_key_status"], "unset")
        self.assertEqual(cleared["api_key_masked"], "未设置")
        self.assertFalse(cleared["has_api_key"])


# ── 来源: test_model_registry_user_scope.py — 模型注册表按用户划分作用域（owner_id 私有池）的回归测试。 ──

def _llm_payload(name: str, *, enabled: bool = True, models: list[str] | None = None) -> dict:
    return {
        "name": name, "provider": "deepseek", "api_style": "chat_completions",
        "base_url": "https://models.example/v1", "api_key": "sk-test",
        "gateway_mode": "base_url", "enabled_tools": [], "enabled": enabled,
        "models": [
            {"name": n, "enabled": True, "vision": False, "settings": {}}
            for n in (models or ["model-a"])
        ],
    }

class RegistryUserScopeTest(unittest.TestCase):
    """owner_id 私有池：可见性、runtime_key 作用域、越权拦截与 runtime 覆盖。"""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        for attr, target in (
            ("db_patch", "LEGACY_DB_PATH"),
            ("path_patch", "REGISTRY_PATH"),
            ("key_patch", "KEY_PATH"),
        ):
            patcher = patch.object(registry, target, root / target.lower())
            setattr(self, attr, patcher.start())
            self.addCleanup(patcher.stop)
        env_patch = patch.dict(os.environ, {"LINGSHU_MODEL_CONFIG_KEY": ""})
        env_patch.start()
        self.addCleanup(env_patch.stop)
        registry.init_model_registry()
        # 平台池 1 条（deepseek，id=1）+ 用户 7/8 各 1 条（deepseek）
        create_llm_provider(_llm_payload("platform-ds"), actor_id=1)
        create_llm_provider(_llm_payload("user7-ds"), actor_id=7, owner_id=7)
        create_llm_provider(_llm_payload("user8-ds"), actor_id=8, owner_id=8)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_owner_id_persisted(self) -> None:
        with patch.object(
            registry, "_read_unlocked",
            wraps=registry._read_unlocked,  # type: ignore[attr-defined]
        ):
            raw = registry._read_unlocked()  # type: ignore[attr-defined]
        by_name = {p["name"]: p for p in raw["providers"]}
        self.assertIsNone(by_name["platform-ds"].get("owner_id"))
        self.assertEqual(by_name["user7-ds"].get("owner_id"), 7)

    def test_visibility_three_scopes(self) -> None:
        user7 = active_llm_providers(owner_user_id=7, owner_is_superadmin=False)
        self.assertEqual([p["name"] for p in user7], ["user7-ds"])
        superadmin = active_llm_providers(owner_user_id=99, owner_is_superadmin=True)
        self.assertEqual(
            sorted(p["name"] for p in superadmin), ["platform-ds"],
            "超管=平台池+自己的私有池（99 号无私有配置时仅平台池）",
        )
        cli = active_llm_providers(owner_user_id=None, owner_is_superadmin=False)
        self.assertEqual([p["name"] for p in cli], ["platform-ds"])
        unset = active_llm_providers(owner_user_id=_UNSET)
        self.assertEqual(len(unset), 3, "_UNSET 哨兵保持旧行为（不过滤）")

    def test_runtime_key_scoped_per_view(self) -> None:
        # 每个视图内 deepseek 均唯一 → runtime_key 均为裸 provider 名，
        # 且互不串（不同用户解析到不同配置）。
        user7 = active_llm_providers(owner_user_id=7)
        self.assertEqual(user7[0]["runtime_key"], "deepseek")
        self.assertEqual(user7[0]["name"], "user7-ds")
        cli = active_llm_providers(owner_user_id=None)
        self.assertEqual(cli[0]["name"], "platform-ds")

    def test_load_runtime_overrides_scoped(self) -> None:
        overrides7 = load_runtime_overrides(owner_user_id=7)
        self.assertIn("deepseek", overrides7["custom_llm_configs"])
        self.assertEqual(
            overrides7["custom_llm_configs"]["deepseek"]["name"], "user7-ds",
        )
        overrides_cli = load_runtime_overrides(owner_user_id=None)
        self.assertEqual(
            overrides_cli["custom_llm_configs"]["deepseek"]["name"], "platform-ds",
        )

    def test_cross_user_update_rejected(self) -> None:
        providers = list_llm_providers(owner_user_id=8)
        target_id = next(p["id"] for p in providers if p["name"] == "user8-ds")
        with self.assertRaises(ModelRegistryError):
            update_llm_provider(
                target_id, _llm_payload("hijack"), actor_id=7,
                actor_user_id=7, actor_is_superadmin=False,
            )
        with self.assertRaises(ModelRegistryError):
            delete_llm_provider(
                target_id, actor_id=7,
                actor_user_id=7, actor_is_superadmin=False,
            )

    def test_superadmin_can_manage_platform(self) -> None:
        providers = list_llm_providers(owner_user_id=99, owner_is_superadmin=True)
        platform_id = next(p["id"] for p in providers if p["name"] == "platform-ds")
        updated = update_llm_provider(
            platform_id, _llm_payload("platform-ds-v2"), actor_id=99,
            actor_user_id=99, actor_is_superadmin=True,
        )
        self.assertEqual(updated["name"], "platform-ds-v2")

    def test_same_name_across_pools_allowed(self) -> None:
        create_llm_provider(_llm_payload("platform-ds"), actor_id=7, owner_id=7)
        # 同名在另一用户池不冲突；同池内仍拒绝
        with self.assertRaises(ModelRegistryError):
            create_llm_provider(_llm_payload("platform-ds"), actor_id=7, owner_id=7)

    def test_embedding_not_filtered_by_scope(self) -> None:
        registry.create_embedding_config(
            {
                "name": "emb", "provider": "openai-compatible",
                "base_url": "https://emb.example/v1", "api_key": "sk-emb",
                "model_name": "text-embedding", "dimensions": 1024,
                "enabled": True,
            },
            actor_id=1,
        )
        for scope in (
            {"owner_user_id": None},
            {"owner_user_id": 7, "owner_is_superadmin": False},
        ):
            overrides = load_runtime_overrides(**scope)
            self.assertEqual(overrides.get("embedding_model"), "text-embedding")


# ── 来源: test_agent_model_bindings.py — 用户级 Agent 模型分工（agent_model_bindings）的单元测试。 ──
#    
#    SQLite 部分把 core.auth 的 DB_PATH 打到临时文件；resolve_role_models 为
#    纯逻辑，直接注入假的 build_model。

class AgentModelBindingsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.db_patch = patch.object(auth, "DB_PATH", Path(self.temp.name) / "users.db")
        self.db_patch.start()
        auth.init_db()
        # 测试用户（直接写库，绕过注册接口的密码策略）
        conn = auth.get_db()
        try:
            conn.execute(
                "INSERT INTO users (username, password_hash) VALUES ('u1', 'x')",
            )
            conn.commit()
            self.user_id = conn.execute(
                "SELECT id FROM users WHERE username='u1'",
            ).fetchone()["id"]
        finally:
            conn.close()

    def tearDown(self) -> None:
        self.db_patch.stop()
        self.temp.cleanup()

    def test_table_migration_and_roundtrip(self) -> None:
        conn = auth.get_db()
        try:
            columns = {row["name"] for row in conn.execute(
                "PRAGMA table_info(agent_model_bindings)",
            )}
        finally:
            conn.close()
        self.assertIn("thinking_intensity", columns)

        self.assertEqual(get_agent_model_bindings(self.user_id), {})
        set_agent_model_binding(
            self.user_id, "brain", "deepseek::2", "glm-5.3", "high",
        )
        set_agent_model_binding(self.user_id, "attack", "zhipu", "glm-5.3")
        bindings = get_agent_model_bindings(self.user_id)
        self.assertEqual(bindings["brain"], {
            "provider": "deepseek::2", "model": "glm-5.3", "thinking_intensity": "high",
        })
        self.assertEqual(bindings["attack"]["thinking_intensity"], None)

        # UPSERT 覆盖 + 单角色清除
        set_agent_model_binding(self.user_id, "brain", "qwen", "qwen3", "low")
        clear_agent_model_binding(self.user_id, "attack")
        bindings = get_agent_model_bindings(self.user_id)
        self.assertEqual(bindings["brain"]["provider"], "qwen")
        self.assertNotIn("attack", bindings)

    def test_invalid_role_and_intensity(self) -> None:
        with self.assertRaises(ValueError):
            set_agent_model_binding(self.user_id, "root", "deepseek", "m")
        with self.assertRaises(ValueError):
            set_agent_model_binding(self.user_id, "brain", "deepseek", "m", "ultra")
        with self.assertRaises(ValueError):
            set_agent_model_binding(self.user_id, "brain", "", "m")
        # 全部合法角色可写入
        for role in AGENT_MODEL_ROLES:
            set_agent_model_binding(self.user_id, role, "deepseek", "m")
        self.assertEqual(set(get_agent_model_bindings(self.user_id)), set(AGENT_MODEL_ROLES))

    def test_resolve_role_models_dedup_and_fallback(self) -> None:
        built: list[tuple[str, str, str]] = []
        counter = {"n": 0}

        def build(provider: str, model: str, intensity: str) -> str:
            built.append((provider, model, intensity))
            counter["n"] += 1
            return f"instance-{counter['n']}"

        def failing(provider: str, model: str, intensity: str) -> str:
            if provider == "gone":
                raise ValueError("模型提供商未启用或不存在: gone")
            return build(provider, model, intensity)

        bindings = {
            "brain": {"provider": "a", "model": "m1", "thinking_intensity": None},
            "attack": {"provider": "a", "model": "m1", "thinking_intensity": None},
            "recon": {"provider": "a", "model": "m2", "thinking_intensity": "high"},
            "triage": {"provider": "gone", "model": "m3", "thinking_intensity": None},
            "summary": {"provider": "", "model": "", "thinking_intensity": None},
        }
        shared = "shared-main"
        resolved, warnings = resolve_role_models(bindings, failing, shared, "medium")

        # (a,m1) 只构建一次；brain/attack 共享同一实例
        self.assertEqual(resolved["brain"], resolved["attack"])
        self.assertEqual(len([b for b in built if b[:2] == ("a", "m1")]), 1)
        # 显式 intensity 覆盖默认值；未填时用默认
        self.assertIn(("a", "m2", "high"), built)
        self.assertIn(("a", "m1", "medium"), built)
        # 失效绑定不进入 resolved（调用方按主模型回退）并产生告警；空绑定被跳过
        self.assertNotIn("triage", resolved)
        self.assertNotIn("summary", resolved)
        self.assertEqual(len(warnings), 1)
        self.assertIn("triage", warnings[0])


# ── 来源: test_deepseek_vision.py — DeepSeek V4 Flash Vision 模型与任务级图片权限测试。 ──

def _image_message(path: Path) -> UserMsg:
    return UserMsg(
        name="user",
        content=[
            TextBlock(text="分析图片"),
            DataBlock(
                source=URLSource(url=path.as_uri(), media_type="image/png"),
                name=path.name,
            ),
        ],
    )

def _model(name: str, *, vision: bool) -> DeepSeekResponsesModel:
    return DeepSeekResponsesModel(
        credential=OpenAICredential(
            api_key=SecretStr("test-key"),
            base_url="https://api.deepseek.invalid/v1",
        ),
        model=name,
        parameters=DeepSeekResponsesModel.Parameters(
            thinking_enable=True,
            reasoning_effort="high",
        ),
        vision=vision,
        stream=False,
    )

class DeepSeekVisionRequestTest(unittest.IsolatedAsyncioTestCase):
    def test_web_thinking_intensity_mapping(self) -> None:
        self.assertEqual(resolve_thinking_intensity("off"), (False, "none"))
        self.assertEqual(resolve_thinking_intensity("medium"), (True, "high"))
        self.assertEqual(resolve_thinking_intensity("high"), (True, "max"))

    async def test_vision_message_is_encoded_as_responses_input_image(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            image_path = Path(tmp) / "evidence.png"
            Image.new("RGB", (8, 6), "white").save(image_path)
            model = _model(VISION_MODEL, vision=True)
            model.client.post = AsyncMock(return_value=SimpleNamespace())
            sentinel = object()
            with patch.object(
                model,
                "_parse_completion_response",
                return_value=sentinel,
            ):
                result = await model._call_api(VISION_MODEL, [_image_message(image_path)])

            self.assertIs(result, sentinel)
            body = model.client.post.await_args.kwargs["body"]
            image_block = body["input"][0]["content"][1]
            self.assertEqual(image_block["type"], "input_image")
            self.assertTrue(image_block["image_url"].startswith("data:image/png;base64,"))
            self.assertEqual(body["reasoning"], {"effort": "high"})

    async def test_non_vision_model_rejects_image_before_http_request(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            image_path = Path(tmp) / "evidence.png"
            Image.new("RGB", (2, 2)).save(image_path)
            model = _model("deepseek-v4-flash", vision=False)
            model.client.post = AsyncMock()
            with self.assertRaisesRegex(ValueError, "图片输入仅支持"):
                await model._call_api("deepseek-v4-flash", [_image_message(image_path)])
            model.client.post.assert_not_awaited()

class VisionToolTest(unittest.IsolatedAsyncioTestCase):
    async def test_tool_reads_only_authorized_valid_images(self) -> None:
        class FakeVisionModel:
            async def __call__(self, messages):
                self.messages = messages

                async def chunks():
                    yield ChatResponse(
                        content=[TextBlock(text="图片中存在二维码和登录表单")],
                        is_last=True,
                    )

                return chunks()

        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            root = Path(tmp)
            image_path = root / "screen.webp"
            Image.new("RGB", (16, 12), "red").save(image_path)
            outside_path = Path(outside) / "secret.png"
            Image.new("RGB", (1, 1)).save(outside_path)
            fake = FakeVisionModel()
            tool = create_vision_analysis_tool(fake, [root])

            result = await tool._func(image_path="screen.webp", question="寻找视觉线索")
            self.assertIn("尺寸=16x12", result)
            self.assertIn("二维码和登录表单", result)
            denied = await tool._func(image_path=str(outside_path))
            self.assertIn("视觉分析拒绝", denied)
            self.assertIn("不在本任务授权工作区", denied)

    async def test_tool_checks_real_format_instead_of_extension(self) -> None:
        class UnusedModel:
            async def __call__(self, messages):  # pragma: no cover
                raise AssertionError("无效图片不应调用模型")

        with tempfile.TemporaryDirectory() as tmp:
            fake_image = Path(tmp) / "fake.png"
            fake_image.write_text("not an image", encoding="utf-8")
            tool = create_vision_analysis_tool(UnusedModel(), [tmp])
            result = await tool._func(image_path="fake.png")
            self.assertIn("文件内容不是有效图片", result)
