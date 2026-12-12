"""
محرك القواعد الحتمي (RuleEngine)

الغرض من الملف:
    يحلل الملاحظات المطبّعة (Observations) باستخدام قواعد أمنية موضوعية وثابتة
    بدون الحاجة إلى نموذج ذكاء اصطناعي، لإنتاج نتائج (Findings) صادقة ومرتبطة
    بأدلتها الأصلية (evidence_ids) دون أي هلوسة أو تضخيم.

أهميته للمثال الواقعي (roknnethal.com):
    يقرأ الملاحظات التي جمعناها من DNS وHTTP وTLS وWebPosture، ويجيب فوراً
    على أسئلة مختبر الاختراق:
    - هل هناك ترويسات حماية مفقودة (مثل HSTS أو CSP)؟
    - هل ملفات مثل /.env أو /.git/HEAD مكشوفة فعلاً أم محمية؟
    - هل إعدادات CORS أو الكوكيز آمنة؟
    - هل توجد منافذ قواعد بيانات مكشوفة (عند فحص Nmap)؟
"""

from __future__ import annotations

from sia.models import Finding, Observation, ReasoningSource, Severity

_SECURITY_HEADERS: dict[str, tuple[Severity, str]] = {
    "strict-transport-security": (
        Severity.MEDIUM,
        "Missing Strict-Transport-Security (HSTS) header allows downgrade or SSL-stripping risks.",
    ),
    "content-security-policy": (
        Severity.LOW,
        "Missing Content-Security-Policy (CSP) header reduces defense-in-depth against XSS.",
    ),
    "x-frame-options": (
        Severity.LOW,
        "Missing X-Frame-Options header may allow clickjacking if frame-ancestors is not set in CSP.",
    ),
    "x-content-type-options": (
        Severity.LOW,
        "Missing X-Content-Type-Options: nosniff header allows MIME-type sniffing in older browsers.",
    ),
}

_SENSITIVE_DB_PORTS: dict[int, str] = {
    1433: "MSSQL",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
}


class RuleEngine:
    """محرك تحليل حتمي يحوّل الـ Observations إلى Findings موثقة بالأدلة."""

    def evaluate(self, observations: list[Observation]) -> list[Finding]:
        """تطبيق جميع القواعد الأمنية على قائمة الملاحظات وإرجاع النتائج."""
        findings: list[Finding] = []
        findings.extend(self._check_http_headers(observations))
        findings.extend(self._check_tls(observations))
        findings.extend(self._check_dns_spf(observations))
        findings.extend(self._check_sensitive_paths(observations))
        findings.extend(self._check_cors(observations))
        findings.extend(self._check_cookies(observations))
        findings.extend(self._check_open_db_ports(observations))
        return findings

    def _check_http_headers(self, observations: list[Observation]) -> list[Finding]:
        http_responses = [o for o in observations if o.category == "http_response"]
        if not http_responses:
            return []

        header_obs = [o for o in observations if o.category == "http_header"]
        present_headers = {str(o.data.get("name", "")).lower() for o in header_obs}
        ev_ids = sorted({o.evidence_id for o in http_responses})
        obs_ids = [o.observation_id for o in http_responses]

        findings: list[Finding] = []
        for header_name, (severity, desc) in _SECURITY_HEADERS.items():
            if header_name not in present_headers:
                findings.append(
                    Finding(
                        title=f"Missing HTTP Security Header: {header_name}",
                        description=desc,
                        severity=severity,
                        confidence=0.95,
                        evidence_ids=ev_ids,
                        observation_ids=obs_ids,
                        reasoning_source=ReasoningSource.RULE,
                        requires_verification=False,
                        verification_notes="Verified directly from captured HTTP response headers.",
                    )
                )

        if "cf-ray" in present_headers or "cf-cache-status" in present_headers:
            findings.append(
                Finding(
                    title="CDN / WAF Protection Detected (Cloudflare)",
                    description="Cloudflare headers observed; provides baseline DDoS/WAF mitigation.",
                    severity=Severity.INFO,
                    confidence=0.95,
                    evidence_ids=ev_ids,
                    observation_ids=[o.observation_id for o in header_obs if o.data.get("name") in {"cf-ray", "cf-cache-status"}],
                    reasoning_source=ReasoningSource.RULE,
                    requires_verification=False,
                )
            )
        return findings

    def _check_tls(self, observations: list[Observation]) -> list[Finding]:
        findings: list[Finding] = []
        for obs in observations:
            if obs.category != "tls_certificate":
                continue
            version = str(obs.data.get("tls_version", ""))
            if version in {"TLSv1", "TLSv1.1", "SSLv3"}:
                findings.append(
                    Finding(
                        title=f"Deprecated TLS Protocol Negotiated: {version}",
                        description="Legacy TLS versions (< 1.2) have known cryptographic weaknesses.",
                        severity=Severity.MEDIUM,
                        confidence=0.95,
                        evidence_ids=[obs.evidence_id],
                        observation_ids=[obs.observation_id],
                        reasoning_source=ReasoningSource.RULE,
                        requires_verification=False,
                    )
                )
        return findings

    def _check_dns_spf(self, observations: list[Observation]) -> list[Finding]:
        dns_obs = [o for o in observations if o.category == "dns_record"]
        if not dns_obs:
            return []
        has_spf = any("v=spf1" in str(o.data.get("value", "")).lower() for o in dns_obs)
        if has_spf:
            return []
        return [
            Finding(
                title="No SPF Record Observed in Root Domain TXT Records",
                description="No 'v=spf1' TXT record was observed; if the domain sends email, spoofing risk increases.",
                severity=Severity.LOW,
                confidence=0.80,
                evidence_ids=sorted({o.evidence_id for o in dns_obs}),
                observation_ids=[o.observation_id for o in dns_obs],
                reasoning_source=ReasoningSource.RULE,
                requires_verification=True,
                verification_notes="Confirm whether this domain is used for sending email.",
            )
        ]

    def _check_sensitive_paths(self, observations: list[Observation]) -> list[Finding]:
        findings: list[Finding] = []
        sensitive_targets = {"/.env", "/.git/HEAD", "/openapi.json", "/swagger.json"}
        for obs in observations:
            if obs.category != "web_path_check":
                continue
            path = str(obs.data.get("path", ""))
            status = obs.data.get("status_code")
            ctype = str(obs.data.get("content_type", "")).lower()
            prefix = str(obs.data.get("sample_prefix", "")).lower()

            if path in sensitive_targets and status == 200:
                # تجنب الإنذار الكاذب إذا كان الموقع يرجع صفحة HTML عامة (SPA Fallback)
                if "text/html" in ctype and "<html" in prefix:
                    continue
                findings.append(
                    Finding(
                        title=f"Potentially Exposed Sensitive Endpoint: {path}",
                        description=f"Path '{path}' returned HTTP 200 with Content-Type '{ctype}'.",
                        severity=Severity.HIGH if path in {"/.env", "/.git/HEAD"} else Severity.MEDIUM,
                        confidence=0.85,
                        evidence_ids=[obs.evidence_id],
                        observation_ids=[obs.observation_id],
                        reasoning_source=ReasoningSource.RULE,
                        requires_verification=True,
                        verification_notes="Inspect saved evidence snippet to confirm non-public content.",
                    )
                )
        return findings

    def _check_cors(self, observations: list[Observation]) -> list[Finding]:
        findings: list[Finding] = []
        for obs in observations:
            if obs.category != "cors_check":
                continue
            allow_origin = str(obs.data.get("allow_origin") or "")
            tested_origin = str(obs.data.get("tested_origin") or "")
            allow_creds = str(obs.data.get("allow_credentials") or "").lower() == "true"

            if allow_origin == tested_origin and tested_origin:
                findings.append(
                    Finding(
                        title="CORS Reflects Untrusted Origin",
                        description="Server reflected an arbitrary Origin header in Access-Control-Allow-Origin.",
                        severity=Severity.HIGH if allow_creds else Severity.MEDIUM,
                        confidence=0.90,
                        evidence_ids=[obs.evidence_id],
                        observation_ids=[obs.observation_id],
                        reasoning_source=ReasoningSource.RULE,
                        requires_verification=True,
                    )
                )
        return findings

    def _check_cookies(self, observations: list[Observation]) -> list[Finding]:
        findings: list[Finding] = []
        for obs in observations:
            if obs.category != "set_cookie":
                continue
            raw_cookie = str(obs.data.get("raw", ""))
            lower = raw_cookie.lower()
            missing: list[str] = []
            if "httponly" not in lower:
                missing.append("HttpOnly")
            if "secure" not in lower:
                missing.append("Secure")
            if "samesite" not in lower:
                missing.append("SameSite")
            if missing:
                findings.append(
                    Finding(
                        title=f"Cookie Missing Security Flags: {', '.join(missing)}",
                        description="Set-Cookie header lacks recommended session protection attributes.",
                        severity=Severity.LOW,
                        confidence=0.90,
                        evidence_ids=[obs.evidence_id],
                        observation_ids=[obs.observation_id],
                        reasoning_source=ReasoningSource.RULE,
                        requires_verification=False,
                    )
                )
        return findings

    def _check_open_db_ports(self, observations: list[Observation]) -> list[Finding]:
        findings: list[Finding] = []
        for obs in observations:
            if obs.category != "open_port":
                continue
            port = int(obs.data.get("port", 0))
            if port in _SENSITIVE_DB_PORTS:
                db_name = _SENSITIVE_DB_PORTS[port]
                findings.append(
                    Finding(
                        title=f"Exposed Database Port Detected: {port} ({db_name})",
                        description=f"Database port {port} ({db_name}) was observed open; verify firewall restrictions.",
                        severity=Severity.HIGH,
                        confidence=0.95,
                        evidence_ids=[obs.evidence_id],
                        observation_ids=[obs.observation_id],
                        reasoning_source=ReasoningSource.RULE,
                        requires_verification=True,
                    )
                )
        return findings
