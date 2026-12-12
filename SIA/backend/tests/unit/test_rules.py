"""
اختبارات الوحدة لمحرك القواعد الحتمي (RuleEngine)

الغرض من الملف:
    التحقق من أن RuleEngine يكتشف ترويسات الحماية المفقودة، ويعزف عن
    الإنذارات الكاذبة (مثل صفحات SPA HTML)، ويكتشف CORS ومنافذ قواعد البيانات.
"""

from __future__ import annotations

import unittest

from sia.intelligence import RuleEngine
from sia.models import Observation, ReasoningSource, Severity


class TestRuleEngine(unittest.TestCase):
    """اختبارات القواعد الأمنية الحتمية."""

    def setUp(self) -> None:
        self.engine = RuleEngine()

    def test_detects_missing_security_headers(self) -> None:
        observations = [
            Observation(
                evidence_id="ev_1",
                target="roknnethal.com",
                category="http_response",
                data={"status_code": 200},
            ),
            Observation(
                evidence_id="ev_1",
                target="roknnethal.com",
                category="http_header",
                data={"name": "cf-ray", "value": "12345"},
            ),
        ]
        findings = self.engine.evaluate(observations)
        titles = [f.title for f in findings]
        self.assertIn("Missing HTTP Security Header: strict-transport-security", titles)
        self.assertIn("CDN / WAF Protection Detected (Cloudflare)", titles)
        for f in findings:
            self.assertEqual(f.reasoning_source, ReasoningSource.RULE)
            self.assertTrue(len(f.evidence_ids) >= 1)

    def test_ignores_spa_html_fallback_on_sensitive_path(self) -> None:
        spa_obs = Observation(
            evidence_id="ev_2",
            target="roknnethal.com",
            category="web_path_check",
            data={
                "path": "/.env",
                "status_code": 200,
                "content_type": "text/html; charset=utf-8",
                "sample_prefix": "<!doctype html><html><body>SPA</body></html>",
            },
        )
        findings = self.engine.evaluate([spa_obs])
        self.assertEqual(findings, [])

    def test_flags_real_exposed_env_file_and_open_db_port(self) -> None:
        observations = [
            Observation(
                evidence_id="ev_3",
                target="roknnethal.com",
                category="web_path_check",
                data={
                    "path": "/.env",
                    "status_code": 200,
                    "content_type": "text/plain",
                    "sample_prefix": "DB_PASSWORD=secret",
                },
            ),
            Observation(
                evidence_id="ev_4",
                target="roknnethal.com",
                category="open_port",
                data={"port": 5432, "protocol": "tcp", "service": "postgresql"},
            ),
        ]
        findings = self.engine.evaluate(observations)
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f.severity == Severity.HIGH for f in findings))


if __name__ == "__main__":
    unittest.main()
