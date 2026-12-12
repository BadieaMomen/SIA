"""
سكربت الفحص الآلي الشامل (Automated Pentest-Style Posture Check) على roknnethal.com

الغرض من الملف:
    يشغّل أتمتة متكاملة وسريعة عبر 5 أدوات متتالية:
    1. dns_lookup       -> DNS و IPs و TXT
    2. subdomain_ct     -> النطاقات الفرعية من crt.sh
    3. tls_certificate  -> الشهادة ونسخة TLS
    4. http_headers     -> ترويسات HTTP والأمان
    5. web_posture      -> المسارات الحساسة و CORS والكوكيز

    ثم يحفظ الأدلة ببصمة SHA-256، يطبع النتائج عبر NormalizationPipeline،
    ويحللها عبر RuleEngine لإخراج تقرير أولي مرتب حسب الخطورة.

طريقة التشغيل من المجلد الرئيسي:
    $env:PYTHONPATH = "SIA/src"
    python SIA/run_roknnethal_check.py
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from sia.intelligence import RuleEngine
from sia.models import Observation, Severity, Task, TaskStatus
from sia.pipeline import NormalizationPipeline
from sia.safety import PolicyConfig, PolicyEngine
from sia.storage import EvidenceStore
from sia.tools import (
    DnsLookupTool,
    HttpHeadersTool,
    SubdomainCtTool,
    TlsCertificateTool,
    ToolRegistry,
    WebPostureTool,
)

_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def main() -> None:
    target_domain = os.environ.get("SIA_DEMO_TARGET", "example.com")

    # 1. السياسة الأمنية: السماح لـ roknnethal.com فقط
    policy = PolicyConfig(
        allowed_domains=[target_domain],
        allow_active_scans=False,
        max_steps=10,
    )
    policy_engine = PolicyEngine(policy)

    # 2. تسجيل جميع أدوات الاستطلاع وفحص الويب
    registry = ToolRegistry()
    registry.register(DnsLookupTool())
    registry.register(SubdomainCtTool())
    registry.register(TlsCertificateTool())
    registry.register(HttpHeadersTool())
    registry.register(WebPostureTool())

    evidence_dir = Path(__file__).resolve().parent / "evidence"
    store = EvidenceStore(evidence_dir)
    normalizer = NormalizationPipeline()
    rule_engine = RuleEngine()

    proposed_tasks = [
        Task(tool_name="dns_lookup", target=target_domain, arguments={"target": target_domain}),
        Task(tool_name="subdomain_ct", target=target_domain, arguments={"target": target_domain}),
        Task(tool_name="tls_certificate", target=target_domain, arguments={"target": target_domain}),
        Task(tool_name="http_headers", target=target_domain, arguments={"target": f"https://{target_domain}"}),
        Task(tool_name="web_posture", target=target_domain, arguments={"target": f"https://{target_domain}"}),
    ]

    all_observations: list[Observation] = []
    print(f"=== بدء الفحص الآلي الشامل على: {target_domain} ===\n")

    for step_index, task in enumerate(proposed_tasks):
        checked_task = policy_engine.evaluate(task, current_step_count=step_index)
        if checked_task.status != TaskStatus.APPROVED:
            print(f"[{checked_task.tool_name}] مرفوض: {checked_task.policy_reason}")
            continue

        tool = registry.get(checked_task.tool_name)
        validated_params = tool.validate_input(checked_task.arguments)
        raw_output = tool.execute(validated_params)

        evidence = store.save(
            task_id=checked_task.task_id,
            source_tool=tool.name,
            target=checked_task.target,
            raw_format=raw_output.raw_format,
            raw_content=raw_output.raw_content,
        )
        observations = normalizer.normalize(evidence, raw_output.raw_content)
        all_observations.extend(observations)
        print(
            f"[{tool.name}] تم | الدليل: {evidence.evidence_id} "
            f"| SHA256 OK: {store.verify_integrity(evidence)} | ملاحظات: {len(observations)}"
        )

    # عرض النطاقات الفرعية المكتشفة إن وجدت
    subdomains = [o.data["subdomain"] for o in all_observations if o.category == "subdomain"]
    if subdomains:
        print(f"\n--- النطاقات الفرعية المكتشفة ({len(subdomains)}) ---")
        for sub in subdomains:
            print(f"  * {sub}")

    # 3. التحليل الحتمي عبر RuleEngine
    findings = rule_engine.evaluate(all_observations)
    findings.sort(key=lambda f: _SEVERITY_ORDER[f.severity])

    print(f"\n=== تقرير التحليل الأولي ({len(findings)} نتائج) ===")
    for idx, finding in enumerate(findings, start=1):
        print(
            f"{idx}. [{finding.severity.value.upper()}] {finding.title} "
            f"(ثقة: {finding.confidence:.0%} | أدلة: {', '.join(finding.evidence_ids)})"
        )
        print(f"   الوصف: {finding.description}")

    # حفظ التقرير الكامل كـ JSON للمراجعة
    report_path = evidence_dir / "latest_report.json"
    report_payload = {
        "target": target_domain,
        "total_observations": len(all_observations),
        "total_findings": len(findings),
        "findings": [f.model_dump(mode="json") for f in findings],
    }
    report_path.write_text(json.dumps(report_payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\nتم حفظ التقرير المنظم في: {report_path}")


if __name__ == "__main__":
    main()
