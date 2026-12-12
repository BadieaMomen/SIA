"""Domain data models for SIA using Pydantic.

These models enforce strict boundaries between:
- Task: an intended unit of work.
- Evidence: immutable raw tool output with provenance and hash.
- Observation: normalized technical fact extracted from Evidence.
- Finding: security conclusion or hypothesis backed by Evidence.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator


def _utc_now() -> datetime:
    """Return the current UTC timestamp."""
    return datetime.now(timezone.utc)


def _new_id(prefix: str) -> str:
    """Generate a prefixed unique identifier."""
    return f"{prefix}_{uuid4().hex[:12]}"


class TaskStatus(str, Enum):
    """Lifecycle states for an agent task."""

    PROPOSED = "proposed"
    VALIDATING_SCOPE = "validating_scope"
    APPROVED = "approved"
    REJECTED = "rejected"
    QUEUED = "queued"
    RUNNING = "running"
    PARTIAL = "partial"
    CANCEL_REQUESTED = "cancel_requested"
    CANCELLED = "cancelled"
    COMPLETED = "completed"
    FAILED = "failed"


class ImpactLevel(str, Enum):
    """Operational impact classification for tools and tasks."""

    PASSIVE = "passive"
    LOW_IMPACT = "low_impact"
    ACTIVE = "active"


class RawFormat(str, Enum):
    """Supported raw output formats from collection tools."""

    JSON = "json"
    XML = "xml"
    CSV = "csv"
    TEXT = "text"


class Severity(str, Enum):
    """Standard security severity levels."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ReasoningSource(str, Enum):
    """Origin of a Finding's reasoning."""

    RULE = "rule"
    LLM = "llm"
    HYBRID = "hybrid"


class Task(BaseModel):
    """Represents a single planned and policy-checked unit of execution."""

    task_id: str = Field(default_factory=lambda: _new_id("task"))
    tool_name: str = Field(..., min_length=1)
    target: str = Field(..., min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    impact_level: ImpactLevel = ImpactLevel.PASSIVE
    status: TaskStatus = TaskStatus.PROPOSED
    policy_reason: str | None = None
    created_at: datetime = Field(default_factory=_utc_now)
    completed_at: datetime | None = None


class Evidence(BaseModel):
    """Immutable reference to raw, unmodified tool output."""

    model_config = ConfigDict(frozen=True)

    evidence_id: str = Field(default_factory=lambda: _new_id("ev"))
    task_id: str = Field(..., min_length=1)
    source_tool: str = Field(..., min_length=1)
    target: str = Field(..., min_length=1)
    raw_format: RawFormat
    storage_uri: str = Field(..., min_length=1)
    sha256_hash: str = Field(..., min_length=64, max_length=64)
    size_bytes: int | None = None
    media_type: str | None = None
    tool_version: str | None = None
    collected_at: datetime = Field(default_factory=_utc_now)
    immutable: Literal[True] = True

    @field_validator("sha256_hash")
    @classmethod
    def validate_sha256_hex(cls, value: str) -> str:
        """Ensure sha256_hash is a valid 64-character hexadecimal digest."""
        normalized = value.lower()
        if any(ch not in "0123456789abcdef" for ch in normalized):
            raise ValueError("sha256_hash must be a 64-character hexadecimal string")
        return normalized


class Observation(BaseModel):
    """Normalized technical fact extracted from raw Evidence without inference."""

    observation_id: str = Field(default_factory=lambda: _new_id("obs"))
    evidence_id: str = Field(..., min_length=1)
    target: str = Field(..., min_length=1)
    category: str = Field(..., min_length=1)
    data: dict[str, Any] = Field(default_factory=dict)
    observed_at: datetime = Field(default_factory=_utc_now)


class Finding(BaseModel):
    """Security inference or potential issue backed by supporting evidence."""

    finding_id: str = Field(default_factory=lambda: _new_id("find"))
    title: str = Field(..., min_length=1)
    description: str = Field(..., min_length=1)
    severity: Severity
    confidence: float = Field(..., ge=0.0, le=1.0)
    evidence_ids: list[str] = Field(..., min_length=1)
    observation_ids: list[str] = Field(default_factory=list)
    reasoning_source: ReasoningSource
    rule_id: str | None = None
    rule_version: str | None = None
    validation_status: str = "unverified"
    finding_status: str = "open"
    requires_verification: bool = True
    verification_notes: str | None = None
    created_at: datetime = Field(default_factory=_utc_now)
