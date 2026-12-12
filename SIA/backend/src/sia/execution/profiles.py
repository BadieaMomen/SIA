"""Scan Profiles and default ToolRegistry builder for SIA."""

from __future__ import annotations

from pydantic import BaseModel

from sia.tools import (
    DnsLookupTool,
    HttpHeadersTool,
    NmapTool,
    SubdomainCtTool,
    TlsCertificateTool,
    ToolRegistry,
    WebPostureTool,
)


class ScanProfile(BaseModel):
    """Versioned scan profile with educational explanation and scope limits."""

    id: str
    name_ar: str
    name_en: str
    impact_classification: str  # PASSIVE_EXTERNAL | ACTIVE_LOW_IMPACT | ACTIVE
    requires_active_approval: bool
    tools: list[str]
    what_it_does_ar: str
    why_we_use_it_ar: str
    what_it_proves_ar: str
    what_it_does_not_cover_ar: str


SCAN_PROFILES: dict[str, ScanProfile] = {
    "passive-recon": ScanProfile(
        id="passive-recon",
        name_ar="استطلاع سلبي (DNS + الشهادات العامة)",
        name_en="Passive Recon",
        impact_classification="PASSIVE_EXTERNAL",
        requires_active_approval=False,
        tools=["dns_lookup", "subdomain_ct"],
        what_it_does_ar="يجمع سجلات DNS (A/NS/MX/TXT) والنطاقات الفرعية من سجلات الشهادات العامة crt.sh دون لمس خادم الهدف مباشرة.",
        why_we_use_it_ar="لبناء خريطة الأصول الأولية ومعرفة الجهة المستضيفة دون إحداث أي ضغط على الهدف.",
        what_it_proves_ar="يثبت وجود سجلات DNS وشهادات تاريخية أو حالية للدومين.",
        what_it_does_not_cover_ar="لا يفحص المنافذ المفتوحة ولا يختبر ثغرات تطبيق الويب أو صحة الخدمات الداخلية.",
    ),
    "tls-posture": ScanProfile(
        id="tls-posture",
        name_ar="فحص وضع التشفير وشهادة TLS",
        name_en="TLS Posture",
        impact_classification="ACTIVE_LOW_IMPACT",
        requires_active_approval=False,
        tools=["tls_certificate"],
        what_it_does_ar="يتصل بمنفذ 443 لقراءة شهادة SSL/TLS ونسخة البروتوكول والأسماء البديلة SANs.",
        why_we_use_it_ar="للتأكد من صلاحية الشهادة واستخدام TLS 1.2/1.3 الحديث.",
        what_it_proves_ar="يثبت النسخة المتفاوض عليها وبيانات الشهادة الحالية.",
        what_it_does_not_cover_ar="لا يختبر جميع خوارزميات التشفير الضعيفة أو ثغرات الخادم الداخلية.",
    ),
    "web-baseline": ScanProfile(
        id="web-baseline",
        name_ar="خط الأساس للويب (DNS + TLS + HTTP + Posture)",
        name_en="Web Baseline",
        impact_classification="ACTIVE_LOW_IMPACT",
        requires_active_approval=False,
        tools=["dns_lookup", "tls_certificate", "http_headers", "web_posture"],
        what_it_does_ar="يفحص DNS والشهادة وترويسات الأمان (HSTS/CSP/XFO) وCORS والكوكيز ومسارات تكوينية محددة.",
        why_we_use_it_ar="يعطي صورة سريعة ومنضبطة عن صلابة إعدادات تطبيق الويب بدون هجمات.",
        what_it_proves_ar="يثبت غياب ترويسات الحماية أو انعكاس CORS أو انكشاف ملفات تكوينية شائعة.",
        what_it_does_not_cover_ar="لا يختبر حقن SQL/XSS ولا يفحص المنطق البرمجي أو الصلاحيات الداخلية.",
    ),
    "safe_tcp_baseline": ScanProfile(
        id="safe_tcp_baseline",
        name_ar="فحص منافذ TCP الآمن (Nmap المقيد)",
        name_en="Safe TCP Port Baseline",
        impact_classification="ACTIVE",
        requires_active_approval=True,
        tools=["nmap_safe_tcp"],
        what_it_does_ar="يشغّل حاوية kali-nmap المعزولة لفحص قائمة منافذ TCP محددة مسبقاً بدون سكربتات استغلال.",
        why_we_use_it_ar="لاكتشاف المنافذ المكشوفة (مثل منافذ قواعد البيانات أو الإدارة) للتحقق من الجدار الناري.",
        what_it_proves_ar="يثبت حالة المنفذ (مفتوح/مغلق) وقت الفحص من نقطة الاتصال.",
        what_it_does_not_cover_ar="لا يفحص جميع المنافذ الـ 65535 ولا يثبت قابلية استغلال الخدمات.",
    ),
}


def build_default_registry() -> ToolRegistry:
    """Create a ToolRegistry populated with all built-in SIA tools."""
    registry = ToolRegistry()
    registry.register(DnsLookupTool())
    registry.register(SubdomainCtTool())
    registry.register(TlsCertificateTool())
    registry.register(HttpHeadersTool())
    registry.register(WebPostureTool())
    registry.register(NmapTool())
    return registry
