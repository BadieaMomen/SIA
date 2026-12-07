"""Unit tests for SIA core domain models."""

from __future__ import annotations

import hashlib
import unittest

from pydantic import ValidationError

from sia.models import (
    Evidence,
    Finding,
    ImpactLevel,
    Observation,
    RawFormat,
    ReasoningSource,
    Severity,
    Task,
    TaskStatus,
)


class TestDomainModels(unittest.TestCase):
    """Verify data contracts, immutability, and validation invariants."""

    def test_task_defaults(self) -> None:
        task = Task(tool_name="nmap_scan", target="example.com")
        self.assertTrue(task.task_id.startswith("task_"))
        self.assertEqual(task.status, TaskStatus.PROPOSED)
        self.assertEqual(task.impact_level, ImpactLevel.PASSIVE)
        self.assertEqual(task.arguments, {})
        self.assertIsNone(task.completed_at)

    def test_evidence_is_immutable_and_validates_sha256(self) -> None:
        digest = hashlib.sha256(b"<nmaprun/>").hexdigest()
        ev = Evidence(
            task_id="task_123",
            source_tool="nmap_scan",
            target="example.com",
            raw_format=RawFormat.XML,
            storage_uri="evidence/ev_1.xml",
            sha256_hash=digest.upper(),
        )
        self.assertEqual(ev.sha256_hash, digest)
        self.assertTrue(ev.immutable)

        with self.assertRaises(ValidationError):
            ev.storage_uri = "modified.xml"  # type: ignore[misc]

    def test_evidence_rejects_invalid_sha256(self) -> None:
        with self.assertRaises(ValidationError):
            Evidence(
                task_id="task_123",
                source_tool="nmap_scan",
                target="example.com",
                raw_format=RawFormat.JSON,
                storage_uri="evidence/ev_1.json",
                sha256_hash="not_a_valid_hash",
            )

    def test_observation_creation(self) -> None:
        obs = Observation(
            evidence_id="ev_123",
            target="example.com",
            category="open_port",
            data={"port": 443, "protocol": "tcp", "service": "https"},
        )
        self.assertTrue(obs.observation_id.startswith("obs_"))
        self.assertEqual(obs.data["port"], 443)

    def test_finding_requires_evidence_and_bounded_confidence(self) -> None:
        with self.assertRaises(ValidationError):
            Finding(
                title="Unbacked finding",
                description="Missing evidence_ids must fail",
                severity=Severity.LOW,
                confidence=0.5,
                evidence_ids=[],
                reasoning_source=ReasoningSource.RULE,
            )

        with self.assertRaises(ValidationError):
            Finding(
                title="Invalid confidence",
                description="Confidence > 1.0 must fail",
                severity=Severity.MEDIUM,
                confidence=1.2,
                evidence_ids=["ev_123"],
                reasoning_source=ReasoningSource.LLM,
            )

        finding = Finding(
            title="Outdated banner observed",
            description="Service banner reports an older version; requires verification.",
            severity=Severity.INFO,
            confidence=0.4,
            evidence_ids=["ev_123"],
            observation_ids=["obs_123"],
            reasoning_source=ReasoningSource.HYBRID,
            requires_verification=True,
        )
        self.assertTrue(finding.finding_id.startswith("find_"))
        self.assertTrue(finding.requires_verification)


if __name__ == "__main__":
    unittest.main()
