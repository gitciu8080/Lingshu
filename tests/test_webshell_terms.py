"""WebShell 线索判定：AntSword 选型与能力上下文共用的唯一实现。"""
from __future__ import annotations

import unittest

from agent.categorize import webshell_terms_present


class WebshellTermsTest(unittest.TestCase):
    def test_positive_and_negative(self) -> None:
        self.assertTrue(webshell_terms_present("发现 webshell: /upload.php"))
        self.assertTrue(webshell_terms_present("shell 密码 abc123"))
        self.assertTrue(webshell_terms_present("蚁剑连接正常"))
        self.assertFalse(webshell_terms_present("未发现 webshell 线索"))
        self.assertFalse(webshell_terms_present("no webshell found"))
        self.assertFalse(webshell_terms_present(""))


if __name__ == "__main__":
    unittest.main()
