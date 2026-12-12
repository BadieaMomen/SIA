"""
أداة استعلام سجلات DNS السلبية (DnsLookupTool)

الغرض من الملف:
    هذه الأداة تستعلم عن عناوين IP (سجلات A/AAAA) وسجلات البريد والخوادم
    (NS, MX, TXT) لأي دومين مصرح به بدون إرسال أي طلبات مباشرة لموقع الهدف.

أهميتها للمثال الواقعي (roknnethal.com):
    تعطينا الصورة الأساسية للبنية التحتية لموقع roknnethal.com:
    - ما هي عناوين IP التي يشير إليها الدومين (هل هو خلف Cloudflare مثلاً)؟
    - من يدير الـ DNS (سجلات NS)؟
    - هل توجد سجلات حماية للبريد مثل SPF داخل سجلات TXT؟
"""

from __future__ import annotations

import json
import re
import socket
import subprocess
import time
from typing import Any

from pydantic import BaseModel, Field, field_validator

from sia.models import ImpactLevel, RawFormat
from sia.tools.base import BaseTool, RawToolOutput

_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9.-]+$")


class DnsLookupInput(BaseModel):
    """عقد التحقق من مدخلات أداة DNS."""

    target: str = Field(..., min_length=1, description="اسم الدومين فقط مثل roknnethal.com")
    timeout_sec: int = Field(default=10, ge=1, le=30)

    @field_validator("target")
    @classmethod
    def validate_domain(cls, value: str) -> str:
        """منع أي محارف خطيرة والتأكد أن المدخل اسم دومين نظيف."""
        cleaned = value.strip().lower()
        if "://" in cleaned:
            cleaned = cleaned.split("://", 1)[1].split("/", 1)[0]
        cleaned = cleaned.split(":", 1)[0]
        if not _HOSTNAME_RE.match(cleaned):
            raise ValueError(f"Invalid domain name: '{value}'")
        return cleaned


class DnsLookupTool(BaseTool):
    """أداة سلبية لجمع سجلات DNS الأساسية بدون استخدام Shell حر."""

    name = "dns_lookup"
    description = "Resolve A/AAAA, NS, MX, and TXT DNS records for an authorized domain."
    impact_level = ImpactLevel.PASSIVE
    input_schema = DnsLookupInput

    def execute(self, params: BaseModel) -> RawToolOutput:
        """تنفيذ الاستعلام وإرجاع النتيجة الخام بصيغة JSON."""
        assert isinstance(params, DnsLookupInput)
        start = time.monotonic()

        ips: list[str] = []
        try:
            addr_info = socket.getaddrinfo(params.target, None)
            ips = sorted({str(item[4][0]) for item in addr_info})
        except OSError as exc:
            duration = int((time.monotonic() - start) * 1000)
            return RawToolOutput(
                raw_format=RawFormat.JSON,
                raw_content=json.dumps({"domain": params.target, "error": str(exc)}),
                exit_code=1,
                duration_ms=duration,
                error=str(exc),
            )

        records: dict[str, list[str]] = {}
        for record_type in ("NS", "MX", "TXT"):
            records[record_type] = self._query_nslookup(
                params.target, record_type, params.timeout_sec
            )

        payload: dict[str, Any] = {
            "domain": params.target,
            "ips": ips,
            "records": records,
        }
        duration = int((time.monotonic() - start) * 1000)
        return RawToolOutput(
            raw_format=RawFormat.JSON,
            raw_content=json.dumps(payload, ensure_ascii=False, indent=2),
            exit_code=0,
            duration_ms=duration,
        )

    @staticmethod
    def _query_nslookup(domain: str, record_type: str, timeout_sec: int) -> list[str]:
        """تشغيل nslookup كقائمة وسائط آمنة (shell=False) لاستخراج السجلات."""
        try:
            proc = subprocess.run(
                ["nslookup", f"-type={record_type}", domain],
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                shell=False,
                check=False,
            )
            lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
            return [line for line in lines if domain in line or "=" in line]
        except Exception:
            return []
