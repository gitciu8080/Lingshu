"""C2 候选推导：从端点与报告文本里找 WebShell/持久控制点。

这里钉两件事：不把普通 `.php` 页面当候选（噪音），也不漏掉证据文本里明确
提到 WebShell 的地址；否定句（“未发现 webshell”）必须排除。
"""
from __future__ import annotations

import unittest

from agent.categorize import extract_c2_candidates, webshell_terms_present


def _mission(**overrides) -> dict:
    base = {
        "target": "10.0.0.5",
        "target_spec": {"host": "10.0.0.5"},
        "endpoints": [],
        "evidence_records": [],
        "findings": [],
        "attack_chain": [],
    }
    base.update(overrides)
    return base


def _endpoint(**overrides) -> dict:
    base = {
        "id": "ep1", "host": "10.0.0.5", "port": 80, "scheme": "http",
        "path": "/", "method": "GET", "title": "", "params": [],
        "source": "Attack", "evidence_ids": [],
    }
    base.update(overrides)
    return base


class WebshellTermsTest(unittest.TestCase):
    def test_positive_and_negative(self) -> None:
        self.assertTrue(webshell_terms_present("发现 webshell: /upload.php"))
        self.assertTrue(webshell_terms_present("shell 密码 abc123"))
        self.assertTrue(webshell_terms_present("蚁剑连接正常"))
        self.assertFalse(webshell_terms_present("未发现 webshell 线索"))
        self.assertFalse(webshell_terms_present("no webshell found"))
        self.assertFalse(webshell_terms_present(""))


class CandidateExtractionTest(unittest.TestCase):
    def test_endpoint_with_shell_hint_becomes_candidate(self) -> None:
        mission = _mission(endpoints=[_endpoint(path="/upload/shell.php")])
        candidates = extract_c2_candidates(mission)
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["url"], "http://10.0.0.5/upload/shell.php")
        self.assertIn("shell", candidates[0]["reason"])

    def test_plain_page_is_not_a_candidate(self) -> None:
        mission = _mission(endpoints=[_endpoint(path="/index.html")])
        self.assertEqual(extract_c2_candidates(mission), [])

    def test_php_extension_alone_is_not_enough(self) -> None:
        mission = _mission(endpoints=[_endpoint(path="/app/login.php")])
        self.assertEqual(
            extract_c2_candidates(mission), [],
            "普通 .php 页面不应污染候选列表",
        )

    def test_endpoint_linked_to_webshell_evidence_is_candidate(self) -> None:
        evidence = {
            "id": "ev1",
            "summary": "发现 webshell 地址 http://10.0.0.5/up.php",
            "source": "Attack",
        }
        mission = _mission(
            endpoints=[_endpoint(path="/up.php", evidence_ids=["ev1"])],
            evidence_records=[evidence],
        )
        candidates = extract_c2_candidates(mission)
        self.assertEqual(len(candidates), 1)
        self.assertIn("WebShell", candidates[0]["reason"])
        self.assertEqual(candidates[0]["evidence_ids"], ["ev1"])

    def test_evidence_only_url_is_extracted(self) -> None:
        mission = _mission(evidence_records=[{
            "id": "ev1",
            "summary": "WebShell 已落地：http://10.0.0.5/cmd.php 密码 abc",
            "source": "Attack",
        }])
        candidates = extract_c2_candidates(mission)
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["url"], "http://10.0.0.5/cmd.php")

    def test_negated_evidence_is_ignored(self) -> None:
        mission = _mission(evidence_records=[{
            "id": "ev1", "summary": "未发现 webshell 线索", "source": "Recon",
        }])
        self.assertEqual(extract_c2_candidates(mission), [])

    def test_evidence_without_url_stays_manual(self) -> None:
        mission = _mission(evidence_records=[{
            "id": "ev1", "summary": "webshell shell_id abc123 已获取", "source": "Attack",
        }])
        candidates = extract_c2_candidates(mission)
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["url"], "")
        self.assertIn("手动", candidates[0]["reason"])

    def test_duplicate_urls_are_collapsed(self) -> None:
        evidence = {
            "id": "ev1",
            "summary": "webshell http://10.0.0.5/up.php 可用",
            "source": "Attack",
        }
        mission = _mission(
            endpoints=[_endpoint(path="/up.php", evidence_ids=["ev1"])],
            evidence_records=[evidence],
        )
        candidates = extract_c2_candidates(mission)
        self.assertEqual(len(candidates), 1, "同一 URL 只保留一条")


if __name__ == "__main__":
    unittest.main()
