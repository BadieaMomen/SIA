"""FastAPI application factory for SIA MVP."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, PlainTextResponse
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from sia.api.schemas import (
    AssetCreate,
    EngagementCreate,
    EngagementUpdate,
    FindingUpdate,
    RemediationNoteCreate,
    RetestCreate,
    ScanRunCreate,
    ScopeItemCreate,
)
from sia.config import get_settings
from sia.database.orm_models import (
    AssetORM,
    AuditEventORM,
    EngagementORM,
    EvidenceORM,
    FindingORM,
    FindingStatusHistoryORM,
    ObservationORM,
    RemediationNoteORM,
    RetestORM,
    ScanRunORM,
    ScopeExclusionORM,
    ScopeTargetORM,
    ToolExecutionORM,
)
from sia.database.session import get_session_factory
from sia.execution.orchestrator import ScanOrchestrator, build_policy_for_engagement
from sia.execution.profiles import SCAN_PROFILES, build_default_registry
from sia.observability import redact_secrets
from sia.reporting import build_report_data, export_csv, export_html
from sia.safety import PolicyEngine
from sia.storage import EvidenceStore
from sia.tools import ToolRegistry


def create_app(
    *,
    session_factory: sessionmaker[Session] | None = None,
    evidence_dir: Path | None = None,
    registry: ToolRegistry | None = None,
    run_scans_inline: bool = False,
) -> FastAPI:
    """Build and configure the SIA FastAPI application."""
    settings = get_settings()
    sf = session_factory or get_session_factory()
    ev_dir = evidence_dir or settings.evidence_dir_path
    ev_dir.mkdir(parents=True, exist_ok=True)
    tool_registry = registry or build_default_registry()
    orchestrator = ScanOrchestrator(sf, evidence_dir=ev_dir, registry=tool_registry)

    app = FastAPI(title="SIA — Security Intelligence & Assessment API", version="0.2.0")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    def get_db_dep():
        db = sf()
        try:
            yield db
        finally:
            db.close()

    @app.get("/api/health")
    def health(db: Session = Depends(get_db_dep)) -> dict:
        db.execute(text("SELECT 1"))
        return {"status": "ok", "service": "sia-api", "database": "connected"}

    @app.get("/api/dashboard")
    def dashboard(db: Session = Depends(get_db_dep)) -> dict:
        engagements = db.query(EngagementORM).count()
        assets = db.query(AssetORM).count()
        runs = db.query(ScanRunORM).order_by(ScanRunORM.created_at.desc()).limit(10).all()
        findings = db.query(FindingORM).all()
        by_sev: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        return {
            "counts": {
                "engagements": engagements,
                "assets": assets,
                "scan_runs": db.query(ScanRunORM).count(),
                "findings": len(findings),
                "evidence": db.query(EvidenceORM).count(),
            },
            "findings_by_severity": by_sev,
            "recent_runs": [
                {
                    "id": r.id,
                    "engagement_id": r.engagement_id,
                    "profile_id": r.profile_id,
                    "target": r.target,
                    "status": r.status,
                    "progress": r.progress,
                    "created_at": r.created_at.isoformat(),
                }
                for r in runs
            ],
        }

    @app.get("/api/profiles")
    def list_profiles() -> list[dict]:
        return [p.model_dump() for p in SCAN_PROFILES.values()]

    @app.get("/api/tools")
    def list_tools() -> list[dict]:
        return tool_registry.list_tools()

    # --- Engagements & Scope ---
    @app.post("/api/engagements")
    def create_engagement(payload: EngagementCreate, db: Session = Depends(get_db_dep)) -> dict:
        eng = EngagementORM(**payload.model_dump())
        db.add(eng)
        db.flush()
        db.add(AuditEventORM(action="engagement_created", entity_type="engagement", entity_id=eng.id))
        db.commit()
        return {"id": eng.id, "name": eng.name, "authorization_status": eng.authorization_status}

    @app.get("/api/engagements")
    def list_engagements(db: Session = Depends(get_db_dep)) -> list[dict]:
        rows = db.query(EngagementORM).order_by(EngagementORM.created_at.desc()).all()
        return [
            {
                "id": e.id,
                "name": e.name,
                "client_name": e.client_name,
                "authorization_ref": e.authorization_ref,
                "authorization_status": e.authorization_status,
                "allow_active_scans": e.allow_active_scans,
                "ends_at": e.ends_at.isoformat() if e.ends_at else None,
                "created_at": e.created_at.isoformat(),
            }
            for e in rows
        ]

    @app.get("/api/engagements/{engagement_id}")
    def get_engagement(engagement_id: str, db: Session = Depends(get_db_dep)) -> dict:
        eng = db.query(EngagementORM).filter(EngagementORM.id == engagement_id).first()
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found")
        scopes = db.query(ScopeTargetORM).filter(ScopeTargetORM.engagement_id == engagement_id).all()
        exclusions = db.query(ScopeExclusionORM).filter(ScopeExclusionORM.engagement_id == engagement_id).all()
        return {
            "id": eng.id,
            "name": eng.name,
            "client_name": eng.client_name,
            "authorization_ref": eng.authorization_ref,
            "authorization_status": eng.authorization_status,
            "allow_active_scans": eng.allow_active_scans,
            "starts_at": eng.starts_at.isoformat() if eng.starts_at else None,
            "ends_at": eng.ends_at.isoformat() if eng.ends_at else None,
            "notes": eng.notes,
            "scopes": [{"id": s.id, "target_type": s.target_type, "value": s.value} for s in scopes],
            "exclusions": [
                {"id": x.id, "target_type": x.target_type, "value": x.value, "reason": x.reason}
                for x in exclusions
            ],
        }

    @app.patch("/api/engagements/{engagement_id}")
    def update_engagement(
        engagement_id: str, payload: EngagementUpdate, db: Session = Depends(get_db_dep)
    ) -> dict:
        eng = db.query(EngagementORM).filter(EngagementORM.id == engagement_id).first()
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found")
        for field, val in payload.model_dump(exclude_unset=True).items():
            setattr(eng, field, val)
        db.add(AuditEventORM(action="engagement_updated", entity_type="engagement", entity_id=eng.id))
        db.commit()
        return {"id": eng.id, "authorization_status": eng.authorization_status, "allow_active_scans": eng.allow_active_scans}

    @app.post("/api/engagements/{engagement_id}/scopes")
    def add_scope_target(
        engagement_id: str, payload: ScopeItemCreate, db: Session = Depends(get_db_dep)
    ) -> dict:
        eng = db.query(EngagementORM).filter(EngagementORM.id == engagement_id).first()
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found")
        item = ScopeTargetORM(
            engagement_id=engagement_id,
            target_type=payload.target_type,
            value=payload.value.strip().lower(),
        )
        db.add(item)
        db.flush()
        db.add(AuditEventORM(action="scope_added", entity_type="scope_target", entity_id=item.id, details=item.value))
        db.commit()
        return {"id": item.id, "target_type": item.target_type, "value": item.value}

    @app.post("/api/engagements/{engagement_id}/exclusions")
    def add_scope_exclusion(
        engagement_id: str, payload: ScopeItemCreate, db: Session = Depends(get_db_dep)
    ) -> dict:
        eng = db.query(EngagementORM).filter(EngagementORM.id == engagement_id).first()
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found")
        item = ScopeExclusionORM(
            engagement_id=engagement_id,
            target_type=payload.target_type,
            value=payload.value.strip().lower(),
            reason=payload.reason,
        )
        db.add(item)
        db.flush()
        db.add(AuditEventORM(action="exclusion_added", entity_type="scope_exclusion", entity_id=item.id, details=item.value))
        db.commit()
        return {"id": item.id, "target_type": item.target_type, "value": item.value, "reason": item.reason}

    # --- Assets ---
    @app.get("/api/assets")
    def list_assets(
        engagement_id: str | None = None,
        q: str | None = None,
        db: Session = Depends(get_db_dep),
    ) -> list[dict]:
        query = db.query(AssetORM)
        if engagement_id:
            query = query.filter(AssetORM.engagement_id == engagement_id)
        if q:
            query = query.filter(AssetORM.value.ilike(f"%{q}%"))
        rows = query.order_by(AssetORM.last_seen.desc()).all()
        return [
            {
                "id": a.id,
                "engagement_id": a.engagement_id,
                "asset_type": a.asset_type,
                "value": a.value,
                "discovery_source": a.discovery_source,
                "in_scope": a.in_scope,
                "criticality": a.criticality,
                "first_seen": a.first_seen.isoformat(),
                "last_seen": a.last_seen.isoformat(),
            }
            for a in rows
        ]

    @app.post("/api/assets")
    def create_asset(payload: AssetCreate, db: Session = Depends(get_db_dep)) -> dict:
        eng = db.query(EngagementORM).filter(EngagementORM.id == payload.engagement_id).first()
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found")
        policy_cfg = build_policy_for_engagement(db, eng)
        in_scope, _ = PolicyEngine(policy_cfg).validator.is_target_allowed(payload.value)
        asset = AssetORM(
            engagement_id=payload.engagement_id,
            asset_type=payload.asset_type,
            value=payload.value.strip().lower(),
            discovery_source="manual",
            in_scope=in_scope,
            criticality=payload.criticality,
        )
        db.add(asset)
        db.commit()
        return {"id": asset.id, "value": asset.value, "in_scope": asset.in_scope}

    # --- Scans ---
    @app.post("/api/scans")
    def create_scan(payload: ScanRunCreate, db: Session = Depends(get_db_dep)) -> dict:
        eng = db.query(EngagementORM).filter(EngagementORM.id == payload.engagement_id).first()
        if not eng:
            raise HTTPException(status_code=404, detail="Engagement not found")
        profile = SCAN_PROFILES.get(payload.profile_id)
        if not profile:
            raise HTTPException(status_code=400, detail=f"Unknown scan profile: {payload.profile_id}")

        # Pre-flight policy check before queuing
        policy_cfg = build_policy_for_engagement(db, eng)
        validator = PolicyEngine(policy_cfg).validator
        allowed, reason = validator.is_target_allowed(payload.target)
        if eng.authorization_status != "approved":
            raise HTTPException(status_code=403, detail="Engagement authorization is not approved.")
        if not allowed:
            raise HTTPException(status_code=403, detail=reason)
        if profile.requires_active_approval and not eng.allow_active_scans:
            raise HTTPException(status_code=403, detail="Active scan profile requires allow_active_scans=True on engagement.")

        run = ScanRunORM(
            engagement_id=eng.id,
            profile_id=profile.id,
            target=payload.target.strip().lower(),
            status="queued",
            progress=0,
        )
        db.add(run)
        db.flush()
        db.add(AuditEventORM(action="scan_started", entity_type="scan_run", entity_id=run.id, details=run.target))
        db.commit()

        if run_scans_inline:
            orchestrator.run_scan(run.id)
            db.refresh(run)
        else:
            orchestrator.launch_async(run.id)

        return {"id": run.id, "status": run.status, "profile_id": run.profile_id, "target": run.target}

    @app.get("/api/scans")
    def list_scans(engagement_id: str | None = None, db: Session = Depends(get_db_dep)) -> list[dict]:
        query = db.query(ScanRunORM)
        if engagement_id:
            query = query.filter(ScanRunORM.engagement_id == engagement_id)
        rows = query.order_by(ScanRunORM.created_at.desc()).all()
        return [
            {
                "id": r.id,
                "engagement_id": r.engagement_id,
                "profile_id": r.profile_id,
                "target": r.target,
                "status": r.status,
                "progress": r.progress,
                "summary": r.summary,
                "created_at": r.created_at.isoformat(),
                "started_at": r.started_at.isoformat() if r.started_at else None,
                "finished_at": r.finished_at.isoformat() if r.finished_at else None,
            }
            for r in rows
        ]

    @app.get("/api/scans/{scan_run_id}")
    def get_scan(scan_run_id: str, db: Session = Depends(get_db_dep)) -> dict:
        run = db.query(ScanRunORM).filter(ScanRunORM.id == scan_run_id).first()
        if not run:
            raise HTTPException(status_code=404, detail="Scan run not found")
        execs = db.query(ToolExecutionORM).filter(ToolExecutionORM.scan_run_id == scan_run_id).all()
        return {
            "id": run.id,
            "engagement_id": run.engagement_id,
            "profile_id": run.profile_id,
            "target": run.target,
            "status": run.status,
            "progress": run.progress,
            "cancel_requested": run.cancel_requested,
            "summary": run.summary,
            "started_at": run.started_at.isoformat() if run.started_at else None,
            "finished_at": run.finished_at.isoformat() if run.finished_at else None,
            "executions": [
                {
                    "id": e.id,
                    "tool_name": e.tool_name,
                    "target": e.target,
                    "status": e.status,
                    "policy_reason": e.policy_reason,
                    "exit_code": e.exit_code,
                    "duration_ms": e.duration_ms,
                    "error_message": e.error_message,
                }
                for e in execs
            ],
        }

    @app.post("/api/scans/{scan_run_id}/cancel")
    def cancel_scan(scan_run_id: str, db: Session = Depends(get_db_dep)) -> dict:
        run = db.query(ScanRunORM).filter(ScanRunORM.id == scan_run_id).first()
        if not run:
            raise HTTPException(status_code=404, detail="Scan run not found")
        run.cancel_requested = True
        if run.status in {"pending", "queued"}:
            run.status = "cancelled"
        db.add(AuditEventORM(action="scan_cancel_requested", entity_type="scan_run", entity_id=run.id))
        db.commit()
        return {"id": run.id, "cancel_requested": True, "status": run.status}

    # --- Observations, Findings & Remediation ---
    @app.get("/api/observations")
    def list_observations(scan_run_id: str | None = None, db: Session = Depends(get_db_dep)) -> list[dict]:
        query = db.query(ObservationORM)
        if scan_run_id:
            query = query.filter(ObservationORM.scan_run_id == scan_run_id)
        rows = query.order_by(ObservationORM.observed_at.desc()).limit(200).all()
        return [
            {
                "id": o.id,
                "evidence_id": o.evidence_id,
                "target": o.target,
                "category": o.category,
                "data": json.loads(o.data_json),
                "observed_at": o.observed_at.isoformat(),
            }
            for o in rows
        ]

    @app.get("/api/findings")
    def list_findings(
        engagement_id: str | None = None,
        severity: str | None = None,
        status: str | None = None,
        q: str | None = None,
        db: Session = Depends(get_db_dep),
    ) -> list[dict]:
        query = db.query(FindingORM)
        if engagement_id:
            query = query.filter(FindingORM.engagement_id == engagement_id)
        if severity:
            query = query.filter(FindingORM.severity == severity)
        if status:
            query = query.filter(FindingORM.status == status)
        if q:
            query = query.filter(FindingORM.title.ilike(f"%{q}%"))
        rows = query.order_by(FindingORM.last_seen.desc()).all()
        return [
            {
                "id": f.id,
                "engagement_id": f.engagement_id,
                "scan_run_id": f.scan_run_id,
                "title": f.title,
                "severity": f.severity,
                "confidence": f.confidence,
                "validation_status": f.validation_status,
                "status": f.status,
                "reasoning_source": f.reasoning_source,
                "rule_id": f.rule_id,
                "evidence_ids": json.loads(f.evidence_ids_json),
                "first_seen": f.first_seen.isoformat(),
                "last_seen": f.last_seen.isoformat(),
            }
            for f in rows
        ]

    @app.get("/api/findings/{finding_id}")
    def get_finding(finding_id: str, db: Session = Depends(get_db_dep)) -> dict:
        f = db.query(FindingORM).filter(FindingORM.id == finding_id).first()
        if not f:
            raise HTTPException(status_code=404, detail="Finding not found")
        notes = db.query(RemediationNoteORM).filter(RemediationNoteORM.finding_id == finding_id).all()
        retests = db.query(RetestORM).filter(RetestORM.finding_id == finding_id).all()
        history = db.query(FindingStatusHistoryORM).filter(FindingStatusHistoryORM.finding_id == finding_id).all()
        return {
            "id": f.id,
            "engagement_id": f.engagement_id,
            "scan_run_id": f.scan_run_id,
            "title": f.title,
            "description": f.description,
            "severity": f.severity,
            "confidence": f.confidence,
            "validation_status": f.validation_status,
            "status": f.status,
            "reasoning_source": f.reasoning_source,
            "rule_id": f.rule_id,
            "rule_version": f.rule_version,
            "evidence_ids": json.loads(f.evidence_ids_json),
            "observation_ids": json.loads(f.observation_ids_json),
            "remediation_guidance": f.remediation_guidance,
            "notes": [{"id": n.id, "author": n.author, "note": n.note, "created_at": n.created_at.isoformat()} for n in notes],
            "retests": [{"id": r.id, "outcome": r.outcome, "notes": r.notes, "created_at": r.created_at.isoformat()} for r in retests],
            "history": [
                {
                    "id": h.id,
                    "old_status": h.old_status,
                    "new_status": h.new_status,
                    "reason": h.reason,
                    "changed_at": h.changed_at.isoformat(),
                }
                for h in history
            ],
        }

    @app.patch("/api/findings/{finding_id}")
    def update_finding(finding_id: str, payload: FindingUpdate, db: Session = Depends(get_db_dep)) -> dict:
        f = db.query(FindingORM).filter(FindingORM.id == finding_id).first()
        if not f:
            raise HTTPException(status_code=404, detail="Finding not found")
        if payload.status and payload.status != f.status:
            db.add(
                FindingStatusHistoryORM(
                    finding_id=f.id,
                    old_status=f.status,
                    new_status=payload.status,
                    reason=payload.reason,
                )
            )
            f.status = payload.status
        if payload.validation_status:
            f.validation_status = payload.validation_status
        db.add(AuditEventORM(action="finding_updated", entity_type="finding", entity_id=f.id))
        db.commit()
        return {"id": f.id, "status": f.status, "validation_status": f.validation_status}

    @app.post("/api/findings/{finding_id}/remediation")
    def add_remediation_note(
        finding_id: str, payload: RemediationNoteCreate, db: Session = Depends(get_db_dep)
    ) -> dict:
        f = db.query(FindingORM).filter(FindingORM.id == finding_id).first()
        if not f:
            raise HTTPException(status_code=404, detail="Finding not found")
        note = RemediationNoteORM(finding_id=finding_id, author=payload.author, note=payload.note)
        db.add(note)
        db.commit()
        return {"id": note.id, "finding_id": finding_id}

    @app.post("/api/findings/{finding_id}/retest")
    def create_retest(finding_id: str, payload: RetestCreate, db: Session = Depends(get_db_dep)) -> dict:
        f = db.query(FindingORM).filter(FindingORM.id == finding_id).first()
        if not f:
            raise HTTPException(status_code=404, detail="Finding not found")
        retest = RetestORM(
            finding_id=finding_id,
            scan_run_id=payload.scan_run_id,
            outcome=payload.outcome,
            notes=payload.notes,
        )
        db.add(retest)
        db.commit()
        return {"id": retest.id, "outcome": retest.outcome}

    # --- Evidence ---
    @app.get("/api/evidence")
    def list_evidence(engagement_id: str | None = None, db: Session = Depends(get_db_dep)) -> list[dict]:
        query = db.query(EvidenceORM)
        if engagement_id:
            query = query.filter(EvidenceORM.engagement_id == engagement_id)
        rows = query.order_by(EvidenceORM.collected_at.desc()).all()
        return [
            {
                "id": e.id,
                "engagement_id": e.engagement_id,
                "scan_run_id": e.scan_run_id,
                "source_tool": e.source_tool,
                "target": e.target,
                "raw_format": e.raw_format,
                "sha256_hash": e.sha256_hash,
                "size_bytes": e.size_bytes,
                "collected_at": e.collected_at.isoformat(),
            }
            for e in rows
        ]

    @app.get("/api/evidence/{evidence_id}")
    def get_evidence(evidence_id: str, db: Session = Depends(get_db_dep)) -> dict:
        ev = db.query(EvidenceORM).filter(EvidenceORM.id == evidence_id).first()
        if not ev:
            raise HTTPException(status_code=404, detail="Evidence not found")
        resolved = Path(ev.storage_uri).resolve()
        if not resolved.is_relative_to(ev_dir.resolve()):
            raise HTTPException(status_code=403, detail="Invalid evidence storage path")
        content = resolved.read_text(encoding="utf-8", errors="replace") if resolved.exists() else ""
        return {
            "id": ev.id,
            "source_tool": ev.source_tool,
            "target": ev.target,
            "raw_format": ev.raw_format,
            "sha256_hash": ev.sha256_hash,
            "size_bytes": ev.size_bytes,
            "collected_at": ev.collected_at.isoformat(),
            "content": redact_secrets(content),
        }

    @app.post("/api/evidence/{evidence_id}/verify")
    def verify_evidence(evidence_id: str, db: Session = Depends(get_db_dep)) -> dict:
        ev = db.query(EvidenceORM).filter(EvidenceORM.id == evidence_id).first()
        if not ev:
            raise HTTPException(status_code=404, detail="Evidence not found")
        resolved = Path(ev.storage_uri).resolve()
        if not resolved.is_relative_to(ev_dir.resolve()) or not resolved.exists():
            return {"id": ev.id, "integrity_valid": False}
        import hashlib
        actual = hashlib.sha256(resolved.read_bytes()).hexdigest()
        return {"id": ev.id, "integrity_valid": actual == ev.sha256_hash, "sha256_hash": ev.sha256_hash}

    # --- Search & Reports ---
    @app.get("/api/search")
    def global_search(q: str = Query(..., min_length=1), db: Session = Depends(get_db_dep)) -> dict:
        assets = db.query(AssetORM).filter(AssetORM.value.ilike(f"%{q}%")).limit(20).all()
        findings = db.query(FindingORM).filter(FindingORM.title.ilike(f"%{q}%")).limit(20).all()
        runs = db.query(ScanRunORM).filter(ScanRunORM.target.ilike(f"%{q}%")).limit(20).all()
        return {
            "assets": [{"id": a.id, "value": a.value, "type": a.asset_type} for a in assets],
            "findings": [{"id": f.id, "title": f.title, "severity": f.severity} for f in findings],
            "scans": [{"id": r.id, "target": r.target, "status": r.status} for r in runs],
        }

    @app.get("/api/engagements/{engagement_id}/report")
    def export_engagement_report(
        engagement_id: str,
        format: Literal["json", "csv", "html"] = "json",
        db: Session = Depends(get_db_dep),
    ):
        try:
            data = build_report_data(db, engagement_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="Engagement not found")
        if format == "csv":
            return PlainTextResponse(export_csv(data), media_type="text/csv; charset=utf-8")
        if format == "html":
            return HTMLResponse(export_html(data))
        return data

    return app


app = create_app()
