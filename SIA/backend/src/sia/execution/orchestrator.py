"""Scan Orchestrator for SIA MVP.

Coordinates:
    Engagement + Scope -> PolicyEngine -> ToolRegistry -> EvidenceStore ->
    NormalizationPipeline -> RuleEngine -> PostgreSQL persistence.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import threading
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy.orm import Session, sessionmaker

from sia.config import get_settings
from sia.database.orm_models import (
    AssetORM,
    AuditEventORM,
    EngagementORM,
    EvidenceORM,
    FindingORM,
    ObservationORM,
    ScanRunORM,
    ScopeExclusionORM,
    ScopeTargetORM,
    ToolExecutionORM,
)
from sia.execution.profiles import SCAN_PROFILES, build_default_registry
from sia.intelligence import RuleEngine
from sia.models import ImpactLevel, Observation, Task, TaskStatus
from sia.observability import get_logger
from sia.pipeline import NormalizationPipeline
from sia.safety import PolicyConfig, PolicyEngine
from sia.storage import EvidenceStore
from sia.tools import ToolRegistry

logger = get_logger("sia.execution.orchestrator")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def build_policy_for_engagement(db: Session, engagement: EngagementORM) -> PolicyConfig:
    """Build a PolicyConfig strictly from DB Engagement, Scopes, and Exclusions."""
    targets = db.query(ScopeTargetORM).filter(ScopeTargetORM.engagement_id == engagement.id).all()
    exclusions = db.query(ScopeExclusionORM).filter(ScopeExclusionORM.engagement_id == engagement.id).all()

    allowed_domains = [t.value for t in targets if t.target_type in {"domain", "url"}]
    allowed_ips = [t.value for t in targets if t.target_type in {"ip", "cidr"}]
    excluded_domains = [e.value for e in exclusions if e.target_type in {"domain", "url"}]
    excluded_ips = [e.value for e in exclusions if e.target_type in {"ip", "cidr"}]

    return PolicyConfig(
        allowed_domains=allowed_domains,
        allowed_ips=allowed_ips,
        excluded_domains=excluded_domains,
        excluded_ips=excluded_ips,
        allow_active_scans=engagement.allow_active_scans,
        allow_low_impact_scans=True,
        authorization_valid=(engagement.authorization_status == "approved"),
        authorization_expires_at=engagement.ends_at,
        max_steps=20,
    )


def _upsert_asset(
    db: Session,
    *,
    engagement_id: str,
    asset_type: str,
    value: str,
    discovery_source: str,
    in_scope: bool,
) -> AssetORM:
    existing = (
        db.query(AssetORM)
        .filter(AssetORM.engagement_id == engagement_id, AssetORM.value == value)
        .first()
    )
    now = _utc_now()
    if existing:
        existing.last_seen = now
        return existing
    asset = AssetORM(
        engagement_id=engagement_id,
        asset_type=asset_type,
        value=value,
        discovery_source=discovery_source,
        in_scope=in_scope,
        first_seen=now,
        last_seen=now,
    )
    db.add(asset)
    db.flush()
    return asset


class ScanOrchestrator:
    """Executes ScanRuns asynchronously in a bounded background thread."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        evidence_dir: Path | None = None,
        registry: ToolRegistry | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._evidence_dir = evidence_dir or get_settings().evidence_dir_path
        self._registry = registry or build_default_registry()
        self._normalizer = NormalizationPipeline()
        self._rule_engine = RuleEngine()

    def launch_async(self, scan_run_id: str) -> None:
        """Start a scan run in a daemon background thread."""
        t = threading.Thread(target=self.run_scan, args=(scan_run_id,), daemon=True)
        t.start()

    def run_scan(self, scan_run_id: str) -> None:
        """Execute all tools in the ScanProfile synchronously (called by worker thread or tests)."""
        db = self._session_factory()
        try:
            scan_run = db.query(ScanRunORM).filter(ScanRunORM.id == scan_run_id).first()
            if not scan_run:
                return
            engagement = db.query(EngagementORM).filter(EngagementORM.id == scan_run.engagement_id).first()
            profile = SCAN_PROFILES.get(scan_run.profile_id)
            if not engagement or not profile:
                scan_run.status = "failed"
                scan_run.summary = "Missing engagement or unknown scan profile."
                scan_run.finished_at = _utc_now()
                db.commit()
                return

            scan_run.status = "running"
            scan_run.started_at = _utc_now()
            scan_run.progress = 5
            db.commit()

            policy_cfg = build_policy_for_engagement(db, engagement)
            policy_engine = PolicyEngine(policy_cfg)
            store = EvidenceStore(self._evidence_dir)

            root_allowed, _ = policy_engine.validator.is_target_allowed(scan_run.target)
            asset_type = "ip_address" if self._is_ip(scan_run.target) else "domain"
            root_asset = _upsert_asset(
                db,
                engagement_id=engagement.id,
                asset_type=asset_type,
                value=policy_engine.validator.extract_host(scan_run.target),
                discovery_source="scan_target",
                in_scope=root_allowed,
            )
            db.commit()

            all_observations: list[Observation] = []
            total_tools = max(len(profile.tools), 1)
            succeeded = 0
            failed_or_rejected = 0

            for idx, tool_name in enumerate(profile.tools):
                db.refresh(scan_run)
                if scan_run.cancel_requested:
                    scan_run.status = "cancelled"
                    scan_run.summary = "Scan cancelled by operator."
                    scan_run.finished_at = _utc_now()
                    db.add(
                        AuditEventORM(
                            action="scan_cancelled",
                            entity_type="scan_run",
                            entity_id=scan_run.id,
                            outcome="cancelled",
                        )
                    )
                    db.commit()
                    return

                tool = self._registry.get(tool_name)
                task = Task(
                    tool_name=tool.name,
                    target=scan_run.target,
                    arguments={"target": scan_run.target},
                    impact_level=tool.impact_level,
                )
                checked = policy_engine.evaluate(task, current_step_count=idx)

                # Extra SSRF / DNS-rebinding check before active/low-impact network calls
                if checked.status == TaskStatus.APPROVED and tool.impact_level in {
                    ImpactLevel.LOW_IMPACT,
                    ImpactLevel.ACTIVE,
                }:
                    ip_ok, ip_reason = self._check_resolved_ips(policy_engine, scan_run.target)
                    if not ip_ok:
                        checked = checked.model_copy(
                            update={"status": TaskStatus.REJECTED, "policy_reason": ip_reason}
                        )

                exec_row = ToolExecutionORM(
                    scan_run_id=scan_run.id,
                    task_id=checked.task_id,
                    tool_name=tool.name,
                    target=checked.target,
                    sanitized_args_json=json.dumps(checked.arguments),
                    status=checked.status.value,
                    policy_reason=checked.policy_reason,
                )
                db.add(exec_row)
                db.commit()

                if checked.status != TaskStatus.APPROVED:
                    failed_or_rejected += 1
                    exec_row.finished_at = _utc_now()
                    db.commit()
                    continue

                params = tool.validate_input(checked.arguments)
                raw_out = tool.execute(params)
                exec_row.exit_code = raw_out.exit_code
                exec_row.duration_ms = raw_out.duration_ms
                exec_row.error_message = raw_out.error
                exec_row.finished_at = _utc_now()

                if raw_out.exit_code != 0 and raw_out.error:
                    exec_row.status = TaskStatus.FAILED.value
                    failed_or_rejected += 1
                else:
                    exec_row.status = TaskStatus.COMPLETED.value
                    succeeded += 1

                ev = store.save(
                    task_id=checked.task_id,
                    source_tool=tool.name,
                    target=checked.target,
                    raw_format=raw_out.raw_format,
                    raw_content=raw_out.raw_content,
                )
                ev_row = EvidenceORM(
                    id=ev.evidence_id,
                    engagement_id=engagement.id,
                    scan_run_id=scan_run.id,
                    task_id=checked.task_id,
                    asset_id=root_asset.id,
                    source_tool=ev.source_tool,
                    target=ev.target,
                    raw_format=ev.raw_format.value,
                    storage_uri=ev.storage_uri,
                    sha256_hash=ev.sha256_hash,
                    size_bytes=len(raw_out.raw_content.encode("utf-8")),
                    collected_at=ev.collected_at,
                )
                db.add(ev_row)

                obs_list = self._normalizer.normalize(ev, raw_out.raw_content)
                for obs in obs_list:
                    all_observations.append(obs)
                    db.add(
                        ObservationORM(
                            id=obs.observation_id,
                            engagement_id=engagement.id,
                            scan_run_id=scan_run.id,
                            evidence_id=ev.evidence_id,
                            asset_id=root_asset.id,
                            target=obs.target,
                            category=obs.category,
                            data_json=json.dumps(obs.data, ensure_ascii=False),
                            observed_at=obs.observed_at,
                        )
                    )
                    # Record discovered subdomains/IPs in Asset Inventory WITHOUT auto-adding to scope!
                    if obs.category == "subdomain" and obs.data.get("subdomain"):
                        sub_val = str(obs.data["subdomain"])
                        sub_allowed, _ = policy_engine.validator.is_target_allowed(sub_val)
                        _upsert_asset(
                            db,
                            engagement_id=engagement.id,
                            asset_type="subdomain",
                            value=sub_val,
                            discovery_source=tool.name,
                            in_scope=sub_allowed,
                        )
                    elif obs.category == "ip_address" and obs.data.get("ip"):
                        ip_val = str(obs.data["ip"])
                        ip_allowed, _ = policy_engine.validator.is_target_allowed(ip_val)
                        _upsert_asset(
                            db,
                            engagement_id=engagement.id,
                            asset_type="ip_address",
                            value=ip_val,
                            discovery_source=tool.name,
                            in_scope=ip_allowed,
                        )

                scan_run.progress = int(((idx + 1) / total_tools) * 90)
                db.commit()

            # Run deterministic RuleEngine and deduplicate by (engagement_id, asset_id, title)
            findings = self._rule_engine.evaluate(all_observations)
            now = _utc_now()
            for f in findings:
                existing_f = (
                    db.query(FindingORM)
                    .filter(
                        FindingORM.engagement_id == engagement.id,
                        FindingORM.asset_id == root_asset.id,
                        FindingORM.title == f.title,
                    )
                    .first()
                )
                if existing_f:
                    existing_f.last_seen = now
                    existing_f.scan_run_id = scan_run.id
                    prev_ev = set(json.loads(existing_f.evidence_ids_json))
                    prev_ev.update(f.evidence_ids)
                    existing_f.evidence_ids_json = json.dumps(sorted(prev_ev))
                else:
                    db.add(
                        FindingORM(
                            id=f.finding_id,
                            engagement_id=engagement.id,
                            scan_run_id=scan_run.id,
                            asset_id=root_asset.id,
                            title=f.title,
                            description=f.description,
                            severity=f.severity.value,
                            confidence=f.confidence,
                            validation_status=f.validation_status,
                            status=f.finding_status,
                            reasoning_source=f.reasoning_source.value,
                            rule_id=f.rule_id or f.title[:48].lower().replace(" ", "_"),
                            rule_version=f.rule_version or "1.0",
                            evidence_ids_json=json.dumps(f.evidence_ids),
                            observation_ids_json=json.dumps(f.observation_ids),
                            remediation_guidance=f.verification_notes,
                            first_seen=now,
                            last_seen=now,
                        )
                    )

            if succeeded > 0 and failed_or_rejected == 0:
                scan_run.status = "completed"
            elif succeeded > 0 and failed_or_rejected > 0:
                scan_run.status = "partial"
            else:
                scan_run.status = "failed"

            scan_run.progress = 100
            scan_run.finished_at = _utc_now()
            scan_run.summary = (
                f"Succeeded: {succeeded}, Failed/Rejected: {failed_or_rejected}, "
                f"Observations: {len(all_observations)}, Findings: {len(findings)}"
            )
            db.commit()
        except Exception as exc:
            logger.error("ScanOrchestrator error", extra={"extra_fields": {"error": str(exc)}})
            scan_run = db.query(ScanRunORM).filter(ScanRunORM.id == scan_run_id).first()
            if scan_run:
                scan_run.status = "failed"
                scan_run.summary = f"Internal error: {exc}"
                scan_run.finished_at = _utc_now()
                db.commit()
        finally:
            db.close()

    @staticmethod
    def _is_ip(target: str) -> bool:
        try:
            ipaddress.ip_address(target.strip())
            return True
        except ValueError:
            return False

    @staticmethod
    def _check_resolved_ips(policy_engine: PolicyEngine, target: str) -> tuple[bool, str]:
        host = policy_engine.validator.extract_host(target)
        try:
            ipaddress.ip_address(host)
            return policy_engine.validator.validate_resolved_ip(host)
        except ValueError:
            pass
        try:
            infos = socket.getaddrinfo(host, None)
            for info in infos:
                ip_str = str(info[4][0])
                ok, reason = policy_engine.validator.validate_resolved_ip(ip_str)
                if not ok:
                    return False, reason
            return True, "All resolved IPs passed scope safety check."
        except OSError:
            return True, "DNS resolution deferred to tool."
