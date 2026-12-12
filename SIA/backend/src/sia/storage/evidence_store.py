"""Immutable Evidence Store for SIA.

Purpose:
    Persists raw tool outputs to disk without modification and computes
    a SHA-256 cryptographic hash for each artifact.

Why this matters:
    - Any Finding must point back to an Evidence record.
    - If someone (or a bug) alters the raw file on disk, verify_integrity()
      detects the tampering immediately.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from sia.models import Evidence, RawFormat
from sia.observability import get_logger

logger = get_logger("sia.storage.evidence")


class EvidenceStore:
    """Stores raw tool outputs as immutable files with SHA-256 integrity checks."""

    def __init__(self, base_dir: Path | str) -> None:
        self._base_dir = Path(base_dir)
        self._base_dir.mkdir(parents=True, exist_ok=True)

    def save(
        self,
        *,
        task_id: str,
        source_tool: str,
        target: str,
        raw_format: RawFormat,
        raw_content: str | bytes,
    ) -> Evidence:
        """Write raw content once to disk and return an immutable Evidence contract."""
        payload = raw_content.encode("utf-8") if isinstance(raw_content, str) else raw_content
        digest = hashlib.sha256(payload).hexdigest()

        # Build the Evidence model first so we get a unique evidence_id
        # Storage URI is relative to base_dir for portability.
        placeholder = Evidence(
            task_id=task_id,
            source_tool=source_tool,
            target=target,
            raw_format=raw_format,
            storage_uri="pending",
            sha256_hash=digest,
        )
        filename = f"{placeholder.evidence_id}.{raw_format.value}"
        file_path = self._base_dir / filename

        # Never overwrite an existing evidence file
        if file_path.exists():
            raise FileExistsError(f"Evidence file already exists: {file_path}")

        file_path.write_bytes(payload)

        evidence = Evidence(
            evidence_id=placeholder.evidence_id,
            task_id=task_id,
            source_tool=source_tool,
            target=target,
            raw_format=raw_format,
            storage_uri=str(file_path),
            sha256_hash=digest,
            collected_at=placeholder.collected_at,
        )
        logger.info(
            "Saved immutable evidence",
            extra={
                "extra_fields": {
                    "evidence_id": evidence.evidence_id,
                    "task_id": task_id,
                    "tool": source_tool,
                    "sha256": digest,
                }
            },
        )
        return evidence

    def read_raw(self, evidence: Evidence) -> bytes:
        """Read the raw bytes for an Evidence record."""
        path = Path(evidence.storage_uri)
        return path.read_bytes()

    def verify_integrity(self, evidence: Evidence) -> bool:
        """Recompute SHA-256 from disk and verify it matches the Evidence contract."""
        actual_hash = hashlib.sha256(self.read_raw(evidence)).hexdigest()
        return actual_hash == evidence.sha256_hash
