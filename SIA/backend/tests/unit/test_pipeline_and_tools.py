"""
اختبارات الوحدة لخط التطبيع والأدوات (Milestone 4)

الغرض من الملف:
    التحقق من أن NormalizationPipeline يعالج الصيغ الثلاث (JSON, XML, CSV)
    بشكل صحيح، وأن أدوات DNS وHTTP ترفض المدخلات غير الصالحة.
"""

from __future__ import annotations

import hashlib
import json
import unittest

from pydantic import ValidationError

from sia.models import Evidence, RawFormat
from sia.pipeline import NormalizationPipeline
from sia.tools import DnsLookupTool, HttpHeadersTool, TlsCertificateTool


def _make_evidence(raw_format: RawFormat, content: str) -> Evidence:
    return Evidence(
        task_id="task_test",
        source_tool="test_tool",
        target="roknnethal.com",
        raw_format=raw_format,
        storage_uri="memory://test",
        sha256_hash=hashlib.sha256(content.encode("utf-8")).hexdigest(),
    )


class TestPipelineAndTools(unittest.TestCase):
    """اختبارات التطبيع والتحقق من مدخلات الأدوات."""

    def setUp(self) -> None:
        self.pipeline = NormalizationPipeline()

    def test_normalizes_json_dns_and_http(self) -> None:
        raw = json.dumps(
            {
                "domain": "roknnethal.com",
                "ips": ["104.21.39.122"],
                "records": {"NS": ["ns1.cloudflare.com"]},
                "status_code": 200,
                "requested_url": "https://roknnethal.com",
                "final_url": "https://roknnethal.com",
                "headers": {"Server": "cloudflare"},
            }
        )
        ev = _make_evidence(RawFormat.JSON, raw)
        obs_list = self.pipeline.normalize(ev, raw)
        categories = [obs.category for obs in obs_list]
        self.assertIn("ip_address", categories)
        self.assertIn("dns_record", categories)
        self.assertIn("http_response", categories)
        self.assertIn("http_header", categories)

    def test_normalizes_nmap_xml_open_ports(self) -> None:
        nmap_xml = """<?xml version="1.0"?>
        <nmaprun>
          <host>
            <ports>
              <port protocol="tcp" portid="443">
                <state state="open"/>
                <service name="https" product="nginx" version="1.24"/>
              </port>
              <port protocol="tcp" portid="22">
                <state state="closed"/>
                <service name="ssh"/>
              </port>
            </ports>
          </host>
        </nmaprun>
        """
        ev = _make_evidence(RawFormat.XML, nmap_xml)
        obs_list = self.pipeline.normalize(ev, nmap_xml)
        self.assertEqual(len(obs_list), 1)
        self.assertEqual(obs_list[0].category, "open_port")
        self.assertEqual(obs_list[0].data["port"], 443)
        self.assertEqual(obs_list[0].data["service"], "https")

    def test_normalizes_csv_rows(self) -> None:
        csv_text = "host,port,status\nroknnethal.com,443,open\n"
        ev = _make_evidence(RawFormat.CSV, csv_text)
        obs_list = self.pipeline.normalize(ev, csv_text)
        self.assertEqual(len(obs_list), 1)
        self.assertEqual(obs_list[0].category, "csv_row")
        self.assertEqual(obs_list[0].data["port"], "443")

    def test_tool_input_validation_rejects_unsafe_inputs(self) -> None:
        dns_tool = DnsLookupTool()
        with self.assertRaises(ValidationError):
            dns_tool.validate_input({"target": "roknnethal.com; whoami"})

        http_tool = HttpHeadersTool()
        with self.assertRaises(ValidationError):
            http_tool.validate_input({"target": "https://roknnethal.com && dir"})

        tls_tool = TlsCertificateTool()
        with self.assertRaises(ValidationError):
            tls_tool.validate_input({"target": "roknnethal.com; id"})

        from sia.models import ImpactLevel

        self.assertEqual(dns_tool.impact_level, ImpactLevel.PASSIVE)
        self.assertEqual(http_tool.impact_level, ImpactLevel.LOW_IMPACT)
        self.assertEqual(tls_tool.impact_level, ImpactLevel.LOW_IMPACT)


if __name__ == "__main__":
    unittest.main()
