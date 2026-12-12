"""Report exporter generating JSON, CSV, and Arabic RTL HTML reports."""

from __future__ import annotations

import csv
import html
import io
import json
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from sia.database.orm_models import (
    EngagementORM,
    EvidenceORM,
    FindingORM,
    ScanRunORM,
    ScopeExclusionORM,
    ScopeTargetORM,
    ToolExecutionORM,
)
from sia.execution.profiles import SCAN_PROFILES


def build_report_data(db: Session, engagement_id: str) -> dict:
    """Assemble full structured report data with coverage and limitations."""
    eng = db.query(EngagementORM).filter(EngagementORM.id == engagement_id).first()
    if not eng:
        raise KeyError("Engagement not found")

    scopes = db.query(ScopeTargetORM).filter(ScopeTargetORM.engagement_id == engagement_id).all()
    exclusions = db.query(ScopeExclusionORM).filter(ScopeExclusionORM.engagement_id == engagement_id).all()
    runs = db.query(ScanRunORM).filter(ScanRunORM.engagement_id == engagement_id).all()
    findings = db.query(FindingORM).filter(FindingORM.engagement_id == engagement_id).all()
    evidences = db.query(EvidenceORM).filter(EvidenceORM.engagement_id == engagement_id).all()

    run_ids = [r.id for r in runs]
    executions = (
        db.query(ToolExecutionORM).filter(ToolExecutionORM.scan_run_id.in_(run_ids)).all()
        if run_ids
        else []
    )

    executed_tools = sorted({e.tool_name for e in executions if e.status == "completed"})
    all_known_tools = sorted({t for p in SCAN_PROFILES.values() for t in p.tools})
    not_executed_tools = [t for t in all_known_tools if t not in executed_tools]

    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "engagement": {
            "id": eng.id,
            "name": eng.name,
            "client_name": eng.client_name,
            "authorization_ref": eng.authorization_ref,
            "authorization_status": eng.authorization_status,
            "allow_active_scans": eng.allow_active_scans,
        },
        "scope_targets": [{"type": s.target_type, "value": s.value} for s in scopes],
        "scope_exclusions": [{"type": e.target_type, "value": e.value, "reason": e.reason} for e in exclusions],
        "scan_runs": [
            {
                "id": r.id,
                "profile_id": r.profile_id,
                "target": r.target,
                "status": r.status,
                "started_at": r.started_at.isoformat() if r.started_at else None,
                "finished_at": r.finished_at.isoformat() if r.finished_at else None,
                "summary": r.summary,
            }
            for r in runs
        ],
        "coverage": {
            "executed_tools": executed_tools,
            "not_executed_tools": not_executed_tools,
            "limitations_note": (
                "This report covers only the executed profiles and authorized scope above. "
                "It does not represent a full penetration test or exploit verification for unexecuted checks."
            ),
        },
        "findings": [
            {
                "id": f.id,
                "title": f.title,
                "description": f.description,
                "severity": f.severity,
                "confidence": f.confidence,
                "validation_status": f.validation_status,
                "status": f.status,
                "rule_id": f.rule_id,
                "evidence_ids": json.loads(f.evidence_ids_json),
                "remediation_guidance": f.remediation_guidance,
            }
            for f in findings
        ],
        "evidence": [
            {
                "id": ev.id,
                "source_tool": ev.source_tool,
                "target": ev.target,
                "sha256_hash": ev.sha256_hash,
                "collected_at": ev.collected_at.isoformat(),
            }
            for ev in evidences
        ],
    }


def export_csv(report: dict) -> str:
    """Render findings list as CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ID", "Title", "Severity", "Confidence", "Validation", "Status", "Evidence IDs"])
    for f in report["findings"]:
        writer.writerow([
            f["id"],
            f["title"],
            f["severity"],
            f["confidence"],
            f["validation_status"],
            f["status"],
            ",".join(f["evidence_ids"]),
        ])
    return buf.getvalue()


def export_html(report: dict) -> str:
    """Render an Arabic RTL HTML assessment report."""
    eng = report["engagement"]
    rows_html = ""
    for f in report["findings"]:
        rows_html += (
            f"<tr><td>{html.escape(f['severity'].upper())}</td>"
            f"<td>{html.escape(f['title'])}</td>"
            f"<td>{int(f['confidence'] * 100)}%</td>"
            f"<td>{html.escape(f['validation_status'])}</td>"
            f"<td>{html.escape(f['status'])}</td>"
            f"<td>{html.escape(', '.join(f['evidence_ids']))}</td></tr>"
        )
    if not rows_html:
        rows_html = "<tr><td colspan='6'>لا توجد نتائج مسجلة بعد.</td></tr>"

    return f"""<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8" />
<title>تقرير SIA — {html.escape(eng['name'])}</title>
<style>
  body {{ font-family: system-ui, sans-serif; margin: 2rem; background: #f8fafc; color: #0f172a; }}
  .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 1.25rem; margin-bottom: 1rem; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 0.5rem; text-align: right; }}
  th {{ background: #f1f5f9; }}
</style>
</head>
<body>
  <h1>تقرير التقييم الأمني — {html.escape(eng['name'])}</h1>
  <div class="card">
    <p><strong>الجهة:</strong> {html.escape(eng['client_name'])}</p>
    <p><strong>مرجع التفويض:</strong> {html.escape(eng['authorization_ref'])} ({html.escape(eng['authorization_status'])})</p>
    <p><strong>تاريخ التوليد (UTC):</strong> {html.escape(report['generated_at_utc'])}</p>
  </div>
  <div class="card">
    <h2>التغطية والقيود (Coverage & Limitations)</h2>
    <p><strong>الأدوات المنفذة:</strong> {html.escape(', '.join(report['coverage']['executed_tools']) or 'لا يوجد')}</p>
    <p><strong>الأدوات غير المنفذة:</strong> {html.escape(', '.join(report['coverage']['not_executed_tools']) or 'لا يوجد')}</p>
    <p>{html.escape(report['coverage']['limitations_note'])}</p>
  </div>
  <div class="card">
    <h2>النتائج الأمنية ({len(report['findings'])})</h2>
    <table>
      <thead><tr><th>الخطورة</th><th>العنوان</th><th>الثقة</th><th>التحقق</th><th>الحالة</th><th>الأدلة</th></tr></thead>
      <tbody>{rows_html}</tbody>
    </table>
  </div>
</body>
</html>"""
