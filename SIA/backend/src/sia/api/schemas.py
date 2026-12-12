"""Pydantic request and response schemas for the SIA FastAPI backend."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class EngagementCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    client_name: str = Field(..., min_length=1, max_length=200)
    authorization_ref: str = Field(..., min_length=1, max_length=200)
    authorization_status: Literal["approved", "pending", "revoked"] = "approved"
    allow_active_scans: bool = False
    starts_at: datetime | None = None
    ends_at: datetime | None = None
    notes: str | None = None


class EngagementUpdate(BaseModel):
    authorization_status: Literal["approved", "pending", "revoked"] | None = None
    allow_active_scans: bool | None = None
    ends_at: datetime | None = None
    notes: str | None = None


class ScopeItemCreate(BaseModel):
    target_type: Literal["domain", "ip", "cidr", "url"]
    value: str = Field(..., min_length=1, max_length=255)
    reason: str | None = None


class AssetCreate(BaseModel):
    engagement_id: str
    asset_type: str = Field(default="domain", min_length=1, max_length=64)
    value: str = Field(..., min_length=1, max_length=255)
    criticality: Literal["low", "medium", "high", "critical"] = "medium"


class ScanRunCreate(BaseModel):
    engagement_id: str
    profile_id: str
    target: str = Field(..., min_length=1, max_length=255)


class FindingUpdate(BaseModel):
    status: Literal["open", "in_progress", "fixed_pending_retest", "closed", "accepted_risk", "reopened"] | None = None
    validation_status: Literal["unverified", "needs_review", "confirmed", "false_positive"] | None = None
    reason: str | None = None


class RemediationNoteCreate(BaseModel):
    note: str = Field(..., min_length=1)
    author: str = Field(default="operator", min_length=1, max_length=64)


class RetestCreate(BaseModel):
    outcome: Literal["pending", "still_present", "resolved"] = "pending"
    notes: str | None = None
    scan_run_id: str | None = None
