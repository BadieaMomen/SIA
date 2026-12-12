"""
أداة فحص وضع الويب والمسارات الحساسة وCORS والكوكيز (WebPostureTool)

الغرض من الملف:
    تفحص بشكل آمن ومنخفض الأثر (قراءة فقط مع مهلة وحدود) أبرز نقاط الضعف
    التكوينية الشائعة في تطبيقات الويب والـ API:
    1. المسارات والملفات التكوينية الحساسة (مثل /.env و /.git/HEAD و /openapi.json).
    2. ملفات التوجيه الأمني (robots.txt و /.well-known/security.txt).
    3. إعدادات CORS (هل يعكس الخادم Origin غير موثوق؟).
    4. أعلام حماية الكوكيز (HttpOnly, Secure, SameSite) إن وُجدت.

أهميتها للمثال الواقعي (roknnethal.com):
    تغنيك عن الفحص اليدوي للمسارات الشائعة وتتحقق بذكاء من نوع المحتوى
    (Content-Type) حتى لا تخلط بين ملف مسرّب حقيقي وبين صفحة HTML عامة
    يرجعها الموقع لأي رابط (SPA Fallback / Soft 404).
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

_CURATED_PATHS: tuple[str, ...] = (
    "/robots.txt",
    "/.well-known/security.txt",
    "/sitemap.xml",
    "/.env",
    "/.git/HEAD",
    "/openapi.json",
    "/swagger.json",
)


class WebPostureInput(BaseModel):
    """عقد التحقق من مدخلات فحص وضع الويب."""

    target: str = Field(..., min_length=1, description="رابط أو دومين الهدف المصرح به")
    timeout_sec: int = Field(default=8, ge=1, le=20)

    @field_validator("target")
    @classmethod
    def normalize_base_url(cls, value: str) -> str:
        cleaned = value.strip().rstrip("/")
        if " " in cleaned:
            raise ValueError("Target URL must not contain spaces.")
        if not cleaned.startswith(("http://", "https://")):
            cleaned = f"https://{cleaned}"
        return cleaned


class WebPostureTool(BaseTool):
    """أداة منخفضة الأثر لفحص المسارات التكوينية وCORS والكوكيز."""

    name = "web_posture"
    description = "Check curated config/API paths, CORS reflection, and Set-Cookie flags safely."
    impact_level = ImpactLevel.LOW_IMPACT
    input_schema = WebPostureInput

    def execute(self, params: BaseModel) -> RawToolOutput:
        """فحص المسارات المحددة مسبقاً وإرجاع النتائج الخام بصيغة JSON."""
        assert isinstance(params, WebPostureInput)
        start = time.monotonic()

        path_results = [
            self._check_path(params.target, path, params.timeout_sec)
            for path in _CURATED_PATHS
        ]
        cors_result = self._check_cors(params.target, params.timeout_sec)
        cookies = self._extract_cookies(params.target, params.timeout_sec)

        payload: dict[str, Any] = {
            "base_url": params.target,
            "path_checks": path_results,
            "cors_check": cors_result,
            "set_cookies": cookies,
        }
        duration = int((time.monotonic() - start) * 1000)
        return RawToolOutput(
            raw_format=RawFormat.JSON,
            raw_content=json.dumps(payload, ensure_ascii=False, indent=2),
            exit_code=0,
            duration_ms=duration,
        )

    @staticmethod
    def _check_path(base_url: str, path: str, timeout_sec: int) -> dict[str, Any]:
        url = f"{base_url}{path}"
        req = urllib.request.Request(
            url,
            method="GET",
            headers={"User-Agent": "SIA-Security-Agent/0.1 (Posture-Check)"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                snippet = resp.read(256).decode("utf-8", errors="replace")
                return {
                    "path": path,
                    "status_code": resp.status,
                    "content_type": resp.headers.get("Content-Type", ""),
                    "sample_prefix": snippet[:120],
                }
        except urllib.error.HTTPError as exc:
            return {
                "path": path,
                "status_code": exc.code,
                "content_type": exc.headers.get("Content-Type", "") if exc.headers else "",
                "sample_prefix": "",
            }
        except Exception as exc:
            return {"path": path, "status_code": None, "error": str(exc), "sample_prefix": ""}

    @staticmethod
    def _check_cors(base_url: str, timeout_sec: int) -> dict[str, Any]:
        test_origin = "https://untrusted-audit-check.example"
        req = urllib.request.Request(
            base_url,
            method="GET",
            headers={
                "User-Agent": "SIA-Security-Agent/0.1 (CORS-Check)",
                "Origin": test_origin,
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                return {
                    "tested_origin": test_origin,
                    "allow_origin": resp.headers.get("Access-Control-Allow-Origin"),
                    "allow_credentials": resp.headers.get("Access-Control-Allow-Credentials"),
                }
        except urllib.error.HTTPError as exc:
            return {
                "tested_origin": test_origin,
                "allow_origin": exc.headers.get("Access-Control-Allow-Origin") if exc.headers else None,
                "allow_credentials": exc.headers.get("Access-Control-Allow-Credentials") if exc.headers else None,
            }
        except Exception as exc:
            return {"tested_origin": test_origin, "error": str(exc)}

    @staticmethod
    def _extract_cookies(base_url: str, timeout_sec: int) -> list[str]:
        req = urllib.request.Request(
            base_url,
            method="GET",
            headers={"User-Agent": "SIA-Security-Agent/0.1 (Cookie-Check)"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                return resp.headers.get_all("Set-Cookie") or []
        except urllib.error.HTTPError as exc:
            return (exc.headers.get_all("Set-Cookie") or []) if exc.headers else []
        except Exception:
            return []
