"""
أداة فحص ترويسات HTTP/HTTPS (HttpHeadersTool)

الغرض من الملف:
    هذه الأداة تتصل بالموقع المصرح به (مثلاً https://roknnethal.com) وتقرأ
    رمز الحالة (مثل 200 OK) وترويسات الاستجابة (Headers) فقط، بدون تحميل
    صفحات كاملة أو إرسال أي حمولات هجومية.

أهميتها للمثال الواقعي (roknnethal.com):
    تُظهر لنا هل الموقع يحوّل تلقائياً إلى HTTPS؟ وهل يستخدم ترويسات حماية
    أساسية مثل Strict-Transport-Security (HSTS) وContent-Security-Policy
    أم يكشف معلومات زائدة في ترويسة Server؟
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any

from pydantic import BaseModel, Field, field_validator

from sia.models import ImpactLevel, RawFormat
from sia.tools.base import BaseTool, RawToolOutput


class HttpHeadersInput(BaseModel):
    """عقد التحقق من مدخلات أداة فحص ترويسات HTTP."""

    target: str = Field(..., min_length=1, description="الدومين أو الرابط المراد فحصه")
    timeout_sec: int = Field(default=10, ge=1, le=30)

    @field_validator("target")
    @classmethod
    def normalize_url(cls, value: str) -> str:
        """التأكد من أن الهدف يبدأ بـ http:// أو https:// ولا يحتوي فراغات."""
        cleaned = value.strip()
        if " " in cleaned:
            raise ValueError("Target URL must not contain spaces.")
        if not cleaned.startswith(("http://", "https://")):
            cleaned = f"https://{cleaned}"
        return cleaned


class HttpHeadersTool(BaseTool):
    """أداة نشطة منخفضة الأثر لجلب ترويسات HTTP من الهدف المصرح به."""

    name = "http_headers"
    description = "Fetch HTTP status code and response headers from an authorized URL."
    impact_level = ImpactLevel.LOW_IMPACT
    input_schema = HttpHeadersInput

    def execute(self, params: BaseModel) -> RawToolOutput:
        """تنفيذ طلب HEAD/GET خفيف وإرجاع النتيجة الخام بصيغة JSON."""
        assert isinstance(params, HttpHeadersInput)
        start = time.monotonic()

        req = urllib.request.Request(
            params.target,
            method="GET",
            headers={"User-Agent": "SIA-Security-Agent/0.1 (Authorized-Check)"},
        )

        try:
            with urllib.request.urlopen(req, timeout=params.timeout_sec) as resp:
                payload: dict[str, Any] = {
                    "requested_url": params.target,
                    "final_url": resp.geturl(),
                    "status_code": resp.status,
                    "headers": dict(resp.headers.items()),
                }
                duration = int((time.monotonic() - start) * 1000)
                return RawToolOutput(
                    raw_format=RawFormat.JSON,
                    raw_content=json.dumps(payload, ensure_ascii=False, indent=2),
                    exit_code=0,
                    duration_ms=duration,
                )
        except urllib.error.HTTPError as exc:
            # حتى عند رجوع 403 أو 404، ترويسات الخادم تظل معلومة مفيدة للتحليل
            payload = {
                "requested_url": params.target,
                "final_url": exc.geturl(),
                "status_code": exc.code,
                "headers": dict(exc.headers.items()) if exc.headers else {},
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
                raw_content=json.dumps({"requested_url": params.target, "error": str(exc)}),
                exit_code=1,
                duration_ms=duration,
                error=str(exc),
            )
