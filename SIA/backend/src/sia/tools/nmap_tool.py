"""
أداة فحص المنافذ الآمن عبر حاوية Nmap (NmapTool)

الغرض من الملف:
    تغلف صورة Docker الموجودة (kali-nmap:latest) لتشغيل فحص منافذ TCP
    مقيد ومحدود (Safe TCP Baseline) فقط، دون السماح بأي وسائط حرة من المستخدم
    أو سكربتات استغلال.

أهمية الأمان:
    - مصنفة كـ ImpactLevel.ACTIVE: لا تعمل إلا إذا سمحت سياسة الـ Engagement
      صراحةً بالفحص النشط.
    - تستخدم subprocess بوسائط ثابتة (shell=False) وتُخرج XML مباشرةً ليقرأه
      NormalizationPipeline.
"""

from __future__ import annotations

import re
import subprocess
import time

from pydantic import BaseModel, Field, field_validator

from sia.config import get_settings
from sia.models import ImpactLevel, RawFormat
from sia.tools.base import BaseTool, RawToolOutput

_HOST_RE = re.compile(r"^[a-zA-Z0-9.:-]+$")
_PORTS_RE = re.compile(r"^[0-9,-]+$")


class NmapSafeInput(BaseModel):
    """مدخلات مقيدة لأداة Nmap الآمنة."""

    target: str = Field(..., min_length=1)
    ports: str = Field(default="21,22,25,80,443,3306,5432,6379,8080,8443")
    timeout_sec: int = Field(default=45, ge=5, le=120)

    @field_validator("target")
    @classmethod
    def validate_target(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if "://" in cleaned:
            cleaned = cleaned.split("://", 1)[1].split("/", 1)[0]
        if not _HOST_RE.match(cleaned):
            raise ValueError(f"Invalid target for NmapTool: '{value}'")
        return cleaned

    @field_validator("ports")
    @classmethod
    def validate_ports(cls, value: str) -> str:
        cleaned = value.strip()
        if not _PORTS_RE.match(cleaned) or len(cleaned) > 100:
            raise ValueError("Invalid ports specification.")
        return cleaned


class NmapTool(BaseTool):
    """غلاف مقيد لتشغيل kali-nmap:latest بإخراج XML منضبط."""

    name = "nmap_safe_tcp"
    description = "Run a constrained TCP connect port scan using kali-nmap:latest with XML output."
    impact_level = ImpactLevel.ACTIVE
    input_schema = NmapSafeInput

    def execute(self, params: BaseModel) -> RawToolOutput:
        assert isinstance(params, NmapSafeInput)
        start = time.monotonic()
        image = get_settings().sia_nmap_image

        # وسائط ثابتة وآمنة: -sT (TCP connect بدون privileged), -Pn, -T3, -p, -oX -
        cmd = [
            "docker",
            "run",
            "--rm",
            image,
            "-sT",
            "-Pn",
            "-T3",
            "--max-retries",
            "1",
            "-p",
            params.ports,
            "-oX",
            "-",
            params.target,
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=params.timeout_sec,
                shell=False,
                check=False,
            )
            duration = int((time.monotonic() - start) * 1000)
            if proc.returncode != 0 or "<nmaprun" not in proc.stdout:
                return RawToolOutput(
                    raw_format=RawFormat.XML,
                    raw_content=proc.stdout or f"<error>{proc.stderr}</error>",
                    exit_code=proc.returncode or 1,
                    duration_ms=duration,
                    error=proc.stderr.strip() or "Nmap container execution failed",
                )
            return RawToolOutput(
                raw_format=RawFormat.XML,
                raw_content=proc.stdout,
                exit_code=0,
                duration_ms=duration,
            )
        except Exception as exc:
            duration = int((time.monotonic() - start) * 1000)
            return RawToolOutput(
                raw_format=RawFormat.XML,
                raw_content=f"<error>{exc}</error>",
                exit_code=1,
                duration_ms=duration,
                error=str(exc),
            )
