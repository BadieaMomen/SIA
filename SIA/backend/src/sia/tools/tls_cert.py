"""
أداة فحص شهادة SSL/TLS (TlsCertificateTool)

الغرض من الملف:
    تتصل بالمنفذ 443 للهدف المصرح به لقراءة شهادة التشفير (SSL/TLS) فقط:
    تاريخ الصلاحية، الجهة المصدرة (Issuer)، نسخة بروتوكول TLS المستخدمة،
    وقائمة الأسماء البديلة (SANs) التي قد تكشف النطاقات الفرعية المرتبطة بالشهادة.

أهميتها للمثال الواقعي (roknnethal.com):
    تخبرنا هل شهادة موقع roknnethal.com سارية وصالحة؟ هل تستخدم TLS حديث
    (مثل TLSv1.3 أو TLSv1.2)؟ وما هي النطاقات الفرعية المغطاة بنفس الشهادة؟
"""

from __future__ import annotations

import json
import re
import socket
import ssl
import time
from typing import Any

from pydantic import BaseModel, Field, field_validator

from sia.models import ImpactLevel, RawFormat
from sia.tools.base import BaseTool, RawToolOutput

_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9.-]+$")


class TlsCertInput(BaseModel):
    """عقد التحقق من مدخلات أداة فحص شهادة TLS."""

    target: str = Field(..., min_length=1, description="اسم الدومين مثل roknnethal.com")
    port: int = Field(default=443, ge=1, le=65535)
    timeout_sec: int = Field(default=10, ge=1, le=30)

    @field_validator("target")
    @classmethod
    def validate_host(cls, value: str) -> str:
        """تنظيف اسم الدومين ومنع أي محارف غير صالحة."""
        cleaned = value.strip().lower()
        if "://" in cleaned:
            cleaned = cleaned.split("://", 1)[1].split("/", 1)[0]
        cleaned = cleaned.split(":", 1)[0]
        if not _HOSTNAME_RE.match(cleaned):
            raise ValueError(f"Invalid hostname for TLS check: '{value}'")
        return cleaned


class TlsCertificateTool(BaseTool):
    """أداة نشطة منخفضة الأثر لقراءة تفاصيل شهادة TLS/SSL بدون أي تعديل أو هجوم."""

    name = "tls_certificate"
    description = "Inspect SSL/TLS certificate validity, issuer, protocol version, and SANs."
    impact_level = ImpactLevel.LOW_IMPACT
    input_schema = TlsCertInput

    def execute(self, params: BaseModel) -> RawToolOutput:
        """الاتصال بالمنفذ الآمن واستخراج بيانات الشهادة بصيغة JSON."""
        assert isinstance(params, TlsCertInput)
        start = time.monotonic()

        context = ssl.create_default_context()
        try:
            with socket.create_connection((params.target, params.port), timeout=params.timeout_sec) as sock:
                with context.wrap_socket(sock, server_hostname=params.target) as ssock:
                    cert = ssock.getpeercert() or {}
                    san_entries = [
                        value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"
                    ]
                    issuer = {
                        key: val
                        for rdn in cert.get("issuer", ())
                        for key, val in rdn
                    }
                    payload: dict[str, Any] = {
                        "domain": params.target,
                        "port": params.port,
                        "tls_version": ssock.version(),
                        "not_before": cert.get("notBefore"),
                        "not_after": cert.get("notAfter"),
                        "issuer": issuer,
                        "san_dns": san_entries,
                    }
                    duration = int((time.monotonic() - start) * 1000)
                    return RawToolOutput(
                        raw_format=RawFormat.JSON,
                        raw_content=json.dumps(payload, ensure_ascii=False, indent=2),
                        exit_code=0,
                        duration_ms=duration,
                    )
        except Exception as exc:
            duration = int((time.monotonic() - start) * 1000)
            return RawToolOutput(
                raw_format=RawFormat.JSON,
                raw_content=json.dumps({"domain": params.target, "error": str(exc)}),
                exit_code=1,
                duration_ms=duration,
                error=str(exc),
            )
