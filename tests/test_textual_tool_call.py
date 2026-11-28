"""文本化工具调用的识别边界（DSML 变体）。

2026-11-28 现场：在已结束会话里发消息，回复正文是
`<｜｜DSML｜｜ calls> <｜｜DSML｜｜ invoke name="spawn_expert">…`——模型想派工，
但那条路径（只读复盘问答）把工具面清空了，于是原生标记原样落进正文。

主循环本来有一层「文本化工具调用」纠错重试，但正则只认 `<tool_call>` /
`<function=`，DeepSeek 的 DSML 标记完全不匹配，纠错梯子形同虚设。
"""
from __future__ import annotations

import unittest

from main import _TEXTUAL_TOOL_CALL_RE


class DsmlDetectionTest(unittest.TestCase):
    def test_detects_ascii_dsml_markup(self) -> None:
        text = '<||DSML|| calls><||DSML|| invoke name="spawn_expert">'
        self.assertIsNotNone(_TEXTUAL_TOOL_CALL_RE.search(text))

    def test_detects_fullwidth_dsml_markup(self) -> None:
        text = '<｜｜DSML｜｜ calls><｜｜DSML｜｜ invoke name="spawn_expert">'
        self.assertIsNotNone(_TEXTUAL_TOOL_CALL_RE.search(text))

    def test_detects_legacy_tag_forms(self) -> None:
        for text in ("<tool_call>", "<function=Read>", "…</function>"):
            self.assertIsNotNone(_TEXTUAL_TOOL_CALL_RE.search(text), text)

    def test_plain_text_mentioning_dsml_is_not_flagged(self) -> None:
        text = "复盘结论：本次攻击链使用了 DSML 编码的信道，未取得 shell。"
        self.assertIsNone(_TEXTUAL_TOOL_CALL_RE.search(text))


if __name__ == "__main__":
    unittest.main()
