"""
خط أنابيب التطبيع (NormalizationPipeline)

الغرض من الملف:
    الأدوات المختلفة تخرج بيانات بصيغ متباينة (JSON أو XML مثل Nmap أو CSV).
    وظيفة هذا الملف هي قراءة الدليل الخام (Evidence) وتحويله إلى قائمة حقائق
    تقنية موحدة الشكل (Observation) دون إطلاق أي أحكام أمنية.

أهميته للمثال الواقعي (roknnethal.com):
    عندما تفحص أدوات DNS وHTTP وTLS موقع roknnethal.com، أو تفحصه أداة Nmap
    بصيغة XML لاحقاً، يقوم هذا المحوّل بتوحيد كل المخرجات إلى ملاحظات مفهومة
    مثل:
    - category="ip_address" -> {"ip": "104.21.39.122"}
    - category="http_header" -> {"name": "server", "value": "cloudflare"}
    - category="tls_certificate" -> {"tls_version": "TLSv1.3", "san_dns": [...]}
    - category="open_port" -> {"port": 443, "service": "https"}
    ليتمكن المحلل (RuleEngine / LLM) من قراءتها بسهولة لاحقاً.
"""

from __future__ import annotations

import csv
import io
import json
import xml.etree.ElementTree as ET
from typing import Any

from sia.models import Evidence, Observation, RawFormat


class NormalizationPipeline:
    """يحوّل المخرجات الخام متعددة الصيغ (JSON / XML / CSV) إلى Observations موحدة."""

    def normalize(self, evidence: Evidence, raw_content: str) -> list[Observation]:
        """توجيه الدليل الخام إلى المحلّل المناسب حسب صيغته."""
        if evidence.raw_format == RawFormat.JSON:
            return self._normalize_json(evidence, raw_content)
        if evidence.raw_format == RawFormat.XML:
            return self._normalize_xml(evidence, raw_content)
        if evidence.raw_format == RawFormat.CSV:
            return self._normalize_csv(evidence, raw_content)

        # للصيغ النصية غير المهيكلة نحتفظ بملاحظة نصية خام بدون تخمين
        return [
            Observation(
                evidence_id=evidence.evidence_id,
                target=evidence.target,
                category="raw_text",
                data={"text": raw_content.strip()},
            )
        ]

    def _normalize_json(self, evidence: Evidence, raw_content: str) -> list[Observation]:
        """استخراج الملاحظات من مخرجات JSON (DNS / HTTP / TLS)."""
        data: Any = json.loads(raw_content)
        observations: list[Observation] = []

        if not isinstance(data, dict):
            return observations

        # 1. معالجة مخرجات DNS
        for ip in data.get("ips", []):
            observations.append(
                Observation(
                    evidence_id=evidence.evidence_id,
                    target=evidence.target,
                    category="ip_address",
                    data={"ip": ip},
                )
            )
        records = data.get("records")
        if isinstance(records, dict):
            for rec_type, values in records.items():
                for val in values:
                    observations.append(
                        Observation(
                            evidence_id=evidence.evidence_id,
                            target=evidence.target,
                            category="dns_record",
                            data={"record_type": rec_type, "value": val},
                        )
                    )

        # 2. معالجة مخرجات HTTP
        if "status_code" in data:
            observations.append(
                Observation(
                    evidence_id=evidence.evidence_id,
                    target=evidence.target,
                    category="http_response",
                    data={
                        "requested_url": data.get("requested_url"),
                        "final_url": data.get("final_url"),
                        "status_code": data.get("status_code"),
                    },
                )
            )
        headers = data.get("headers")
        if isinstance(headers, dict):
            for name, value in headers.items():
                observations.append(
                    Observation(
                        evidence_id=evidence.evidence_id,
                        target=evidence.target,
                        category="http_header",
                        data={"name": name.lower(), "value": str(value)},
                    )
                )

        # 3. معالجة مخرجات شهادة TLS
        if "tls_version" in data:
            observations.append(
                Observation(
                    evidence_id=evidence.evidence_id,
                    target=evidence.target,
                    category="tls_certificate",
                    data={
                        "tls_version": data.get("tls_version"),
                        "not_before": data.get("not_before"),
                        "not_after": data.get("not_after"),
                        "issuer": data.get("issuer"),
                        "san_dns": data.get("san_dns", []),
                    },
                )
            )

        # 4. معالجة مخرجات النطاقات الفرعية (crt.sh)
        for sub in data.get("subdomains", []):
            observations.append(
                Observation(
                    evidence_id=evidence.evidence_id,
                    target=evidence.target,
                    category="subdomain",
                    data={"subdomain": sub, "source": data.get("source", "ct_logs")},
                )
            )

        # 5. معالجة مخرجات وضع الويب (المسارات، CORS، الكوكيز)
        for item in data.get("path_checks", []):
            observations.append(
                Observation(
                    evidence_id=evidence.evidence_id,
                    target=evidence.target,
                    category="web_path_check",
                    data=item,
                )
            )
        cors = data.get("cors_check")
        if isinstance(cors, dict):
            observations.append(
                Observation(
                    evidence_id=evidence.evidence_id,
                    target=evidence.target,
                    category="cors_check",
                    data=cors,
                )
            )
        for cookie_raw in data.get("set_cookies", []):
            observations.append(
                Observation(
                    evidence_id=evidence.evidence_id,
                    target=evidence.target,
                    category="set_cookie",
                    data={"raw": cookie_raw},
                )
            )

        return observations

    def _normalize_xml(self, evidence: Evidence, raw_content: str) -> list[Observation]:
        """استخراج الملاحظات من مخرجات XML (مثل مخرجات Nmap XML)."""
        root = ET.fromstring(raw_content)
        observations: list[Observation] = []

        for port_el in root.findall(".//port"):
            state_el = port_el.find("state")
            service_el = port_el.find("service")
            state = state_el.attrib.get("state", "unknown") if state_el is not None else "unknown"
            if state != "open":
                continue

            observations.append(
                Observation(
                    evidence_id=evidence.evidence_id,
                    target=evidence.target,
                    category="open_port",
                    data={
                        "port": int(port_el.attrib["portid"]),
                        "protocol": port_el.attrib.get("protocol", "tcp"),
                        "service": service_el.attrib.get("name", "") if service_el is not None else "",
                        "product": service_el.attrib.get("product", "") if service_el is not None else "",
                        "version": service_el.attrib.get("version", "") if service_el is not None else "",
                    },
                )
            )
        return observations

    def _normalize_csv(self, evidence: Evidence, raw_content: str) -> list[Observation]:
        """استخراج الملاحظات من مخرجات CSV كصفوف مهيكلة."""
        reader = csv.DictReader(io.StringIO(raw_content))
        observations: list[Observation] = []
        for row in reader:
            observations.append(
                Observation(
                    evidence_id=evidence.evidence_id,
                    target=evidence.target,
                    category="csv_row",
                    data=dict(row),
                )
            )
        return observations
