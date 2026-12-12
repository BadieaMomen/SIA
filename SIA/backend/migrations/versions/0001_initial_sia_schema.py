"""Initial SIA MVP schema.

Revision ID: 0001_initial_sia_schema
Revises:
Create Date: 2026-12-13
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0001_initial_sia_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "engagements",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("client_name", sa.String(length=200), nullable=False),
        sa.Column("authorization_ref", sa.String(length=200), nullable=False),
        sa.Column("authorization_status", sa.String(length=32), nullable=False),
        sa.Column("allow_active_scans", sa.Boolean(), nullable=False),
        sa.Column("starts_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ends_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )

    op.create_table(
        "scope_targets",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("engagement_id", sa.String(length=32), sa.ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False),
        sa.Column("target_type", sa.String(length=32), nullable=False),
        sa.Column("value", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_scope_targets_engagement_id", "scope_targets", ["engagement_id"])

    op.create_table(
        "scope_exclusions",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("engagement_id", sa.String(length=32), sa.ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False),
        sa.Column("target_type", sa.String(length=32), nullable=False),
        sa.Column("value", sa.String(length=255), nullable=False),
        sa.Column("reason", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_scope_exclusions_engagement_id", "scope_exclusions", ["engagement_id"])

    op.create_table(
        "assets",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("engagement_id", sa.String(length=32), sa.ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False),
        sa.Column("asset_type", sa.String(length=64), nullable=False),
        sa.Column("value", sa.String(length=255), nullable=False),
        sa.Column("discovery_source", sa.String(length=64), nullable=False),
        sa.Column("in_scope", sa.Boolean(), nullable=False),
        sa.Column("criticality", sa.String(length=32), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_assets_engagement_id", "assets", ["engagement_id"])
    op.create_index("ix_assets_value", "assets", ["value"])

    op.create_table(
        "scan_runs",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("engagement_id", sa.String(length=32), sa.ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False),
        sa.Column("profile_id", sa.String(length=64), nullable=False),
        sa.Column("target", sa.String(length=255), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("progress", sa.Integer(), nullable=False),
        sa.Column("cancel_requested", sa.Boolean(), nullable=False),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_scan_runs_engagement_id", "scan_runs", ["engagement_id"])
    op.create_index("ix_scan_runs_status", "scan_runs", ["status"])

    op.create_table(
        "tool_executions",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("scan_run_id", sa.String(length=32), sa.ForeignKey("scan_runs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("task_id", sa.String(length=32), nullable=False),
        sa.Column("tool_name", sa.String(length=64), nullable=False),
        sa.Column("tool_version", sa.String(length=32), nullable=False),
        sa.Column("target", sa.String(length=255), nullable=False),
        sa.Column("sanitized_args_json", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("policy_reason", sa.Text(), nullable=True),
        sa.Column("exit_code", sa.Integer(), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_tool_executions_scan_run_id", "tool_executions", ["scan_run_id"])

    op.create_table(
        "evidence",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("engagement_id", sa.String(length=32), sa.ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False),
        sa.Column("scan_run_id", sa.String(length=32), sa.ForeignKey("scan_runs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("task_id", sa.String(length=32), nullable=False),
        sa.Column("asset_id", sa.String(length=32), sa.ForeignKey("assets.id", ondelete="SET NULL"), nullable=True),
        sa.Column("source_tool", sa.String(length=64), nullable=False),
        sa.Column("target", sa.String(length=255), nullable=False),
        sa.Column("raw_format", sa.String(length=16), nullable=False),
        sa.Column("storage_uri", sa.String(length=500), nullable=False),
        sa.Column("sha256_hash", sa.String(length=64), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_evidence_engagement_id", "evidence", ["engagement_id"])
    op.create_index("ix_evidence_scan_run_id", "evidence", ["scan_run_id"])

    op.create_table(
        "observations",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("engagement_id", sa.String(length=32), sa.ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False),
        sa.Column("scan_run_id", sa.String(length=32), sa.ForeignKey("scan_runs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("evidence_id", sa.String(length=32), sa.ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False),
        sa.Column("asset_id", sa.String(length=32), sa.ForeignKey("assets.id", ondelete="SET NULL"), nullable=True),
        sa.Column("target", sa.String(length=255), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("data_json", sa.Text(), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_observations_engagement_id", "observations", ["engagement_id"])
    op.create_index("ix_observations_scan_run_id", "observations", ["scan_run_id"])
    op.create_index("ix_observations_evidence_id", "observations", ["evidence_id"])
    op.create_index("ix_observations_category", "observations", ["category"])

    op.create_table(
        "findings",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("engagement_id", sa.String(length=32), sa.ForeignKey("engagements.id", ondelete="CASCADE"), nullable=False),
        sa.Column("scan_run_id", sa.String(length=32), sa.ForeignKey("scan_runs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("asset_id", sa.String(length=32), sa.ForeignKey("assets.id", ondelete="SET NULL"), nullable=True),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("validation_status", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("reasoning_source", sa.String(length=32), nullable=False),
        sa.Column("rule_id", sa.String(length=64), nullable=True),
        sa.Column("rule_version", sa.String(length=16), nullable=True),
        sa.Column("evidence_ids_json", sa.Text(), nullable=False),
        sa.Column("observation_ids_json", sa.Text(), nullable=False),
        sa.Column("remediation_guidance", sa.Text(), nullable=True),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_findings_engagement_id", "findings", ["engagement_id"])
    op.create_index("ix_findings_scan_run_id", "findings", ["scan_run_id"])
    op.create_index("ix_findings_severity", "findings", ["severity"])
    op.create_index("ix_findings_status", "findings", ["status"])

    op.create_table(
        "finding_status_history",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("finding_id", sa.String(length=32), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
        sa.Column("old_status", sa.String(length=32), nullable=False),
        sa.Column("new_status", sa.String(length=32), nullable=False),
        sa.Column("changed_by", sa.String(length=64), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("changed_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_finding_status_history_finding_id", "finding_status_history", ["finding_id"])

    op.create_table(
        "remediation_notes",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("finding_id", sa.String(length=32), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
        sa.Column("author", sa.String(length=64), nullable=False),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_remediation_notes_finding_id", "remediation_notes", ["finding_id"])

    op.create_table(
        "retests",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("finding_id", sa.String(length=32), sa.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False),
        sa.Column("scan_run_id", sa.String(length=32), sa.ForeignKey("scan_runs.id", ondelete="SET NULL"), nullable=True),
        sa.Column("outcome", sa.String(length=32), nullable=False),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_retests_finding_id", "retests", ["finding_id"])

    op.create_table(
        "audit_events",
        sa.Column("id", sa.String(length=32), primary_key=True),
        sa.Column("actor", sa.String(length=64), nullable=False),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("entity_type", sa.String(length=64), nullable=False),
        sa.Column("entity_id", sa.String(length=64), nullable=False),
        sa.Column("outcome", sa.String(length=32), nullable=False),
        sa.Column("details", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    for tbl in (
        "audit_events",
        "retests",
        "remediation_notes",
        "finding_status_history",
        "findings",
        "observations",
        "evidence",
        "tool_executions",
        "scan_runs",
        "assets",
        "scope_exclusions",
        "scope_targets",
        "engagements",
    ):
        op.drop_table(tbl)
