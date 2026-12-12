"""
أداة اكتشاف النطاقات الفرعية عبر سجلات الشهادات (SubdomainCtTool)

الغرض من الملف:
    تستعلم بشكل سلبي تماماً (بدون إرسال أي طلبات للهدف) من خدمة
    Certificate Transparency (crt.sh) لاستخراج جميع النطاقات الفرعية
    المسجلة تاريخياً أو حالياً في شهادات SSL للدومين.

أهميتها للمثال الواقعي (roknnethal.com):
    تكشف لنا إذا كان هناك نطاق فرعي تجريبي أو منسي مثل:
    api.roknnethal.com أو dev.roknnethal.com أو staging.roknnethal.com
    أصدر شهادة SSL من قبل، وهي من أهم خطوات الاستطلاع لدى مختبري الاختراق.
"""

from __future__ import annotations

import json
import re
import time
import urllib.request
from typing import Any

from pydantic import BaseModel, Field, field_validator

from sia.models import ImpactLevel, RawFormat
from sia.tools.base import BaseTool, RawToolOutput

_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9.-]+$")


class SubdomainCtInput(BaseModel):
    """عقد التحقق من مدخلات أداة استطلاع النطاقات الفرعية."""

    target: str = Field(..., min_length=1, description="الدومين الأساسي مثل roknnethal.com")
    timeout_sec: int = Field(default=15, ge=1, le=30)

    @field_validator("target")
    @classmethod
    def validate_domain(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if "://" in cleaned:
            cleaned = cleaned.split("://", 1)[1].split("/", 1)[0]
        cleaned = cleaned.split(":", 1)[0]
        if not _HOSTNAME_RE.match(cleaned):
            raise ValueError(f"Invalid domain: '{value}'")
        return cleaned


class SubdomainCtTool(BaseTool):
    """أداة سلبية لاستخراج النطاقات الفرعية من سجلات الشهادات العامة (crt.sh)."""

    name = "subdomain_ct"
    description = "Passively discover subdomains from Certificate Transparency logs (crt.sh)."
    impact_level = ImpactLevel.PASSIVE
    input_schema = SubdomainCtInput

    def execute(self, params: BaseModel) -> RawToolOutput:
        """الاستعلام من crt.sh بصيغة JSON وتصفية الأسماء الفريدة."""
        assert isinstance(params, SubdomainCtInput)
        start = time.monotonic()
        url = f"https://crt.sh/?q=%25.{params.target}&output=json"
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "SIA-Security-Agent/0.1 (Passive-CT-Lookup)"},
        )

        try:
            with urllib.request.urlopen(req, timeout=params.timeout_sec) as resp:
                entries: Any = json.loads(resp.read().decode("utf-8"))
                subdomains: set[str] = set()
                if isinstance(entries, list):
                    for item in entries:
                        name_val = str(item.get("name_value", ""))
                        for line in name_val.splitlines():
                            host = line.strip().lower().lstrip("*.")
                            if host == params.target or host.endswith(f".{params.target}"):
                                subdomains.add(host)

                payload = {
                    "domain": params.target,
                    "source": "crt.sh",
                    "subdomains": sorted(subdomains),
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
                raw_content=json.dumps({"domain": params.target, "subdomains": [], "error": str(exc)}),
                exit_code=1,
                duration_ms=duration,
                error=str(exc),
            )
