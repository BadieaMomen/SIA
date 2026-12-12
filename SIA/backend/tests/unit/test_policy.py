"""Unit tests for ScopeValidator and PolicyEngine.

Purpose:
    Proves that SIA strictly enforces the authorized target allowlist,
    blocks active scans by default, and respects max_steps limits.
"""

from __future__ import annotations

import unittest

from sia.models import ImpactLevel, Task, TaskStatus
from sia.safety import PolicyConfig, PolicyEngine


class TestPolicyEngine(unittest.TestCase):
    """Verify policy enforcement rules using an authorized domain example."""

    def setUp(self) -> None:
        self.policy = PolicyConfig(
            allowed_domains=["roknnethal.com"],
            allowed_ips=["203.0.113.10"],
            allow_active_scans=False,
            max_steps=5,
        )
        self.engine = PolicyEngine(self.policy)

    def test_allows_authorized_domain_and_subdomain(self) -> None:
        task_root = Task(tool_name="dns_lookup", target="roknnethal.com")
        res_root = self.engine.evaluate(task_root)
        self.assertEqual(res_root.status, TaskStatus.APPROVED)

        task_sub = Task(tool_name="http_headers", target="https://api.roknnethal.com/health")
        res_sub = self.engine.evaluate(task_sub)
        self.assertEqual(res_sub.status, TaskStatus.APPROVED)

    def test_rejects_unauthorized_domain_and_localhost(self) -> None:
        task_external = Task(tool_name="dns_lookup", target="google.com")
        res_ext = self.engine.evaluate(task_external)
        self.assertEqual(res_ext.status, TaskStatus.REJECTED)

        # Lookalike domain must NOT bypass suffix check
        task_lookalike = Task(tool_name="dns_lookup", target="fakeroknnethal.com")
        res_fake = self.engine.evaluate(task_lookalike)
        self.assertEqual(res_fake.status, TaskStatus.REJECTED)

        task_local = Task(tool_name="http_headers", target="127.0.0.1")
        res_local = self.engine.evaluate(task_local)
        self.assertEqual(res_local.status, TaskStatus.REJECTED)

    def test_blocks_active_scan_unless_explicitly_enabled(self) -> None:
        active_task = Task(
            tool_name="nmap_scan",
            target="roknnethal.com",
            impact_level=ImpactLevel.ACTIVE,
        )
        res_blocked = self.engine.evaluate(active_task)
        self.assertEqual(res_blocked.status, TaskStatus.REJECTED)

        permissive_engine = PolicyEngine(
            PolicyConfig(allowed_domains=["roknnethal.com"], allow_active_scans=True)
        )
        res_allowed = permissive_engine.evaluate(active_task)
        self.assertEqual(res_allowed.status, TaskStatus.APPROVED)

    def test_rejects_when_max_steps_reached(self) -> None:
        task = Task(tool_name="dns_lookup", target="roknnethal.com")
        res = self.engine.evaluate(task, current_step_count=5)
        self.assertEqual(res.status, TaskStatus.REJECTED)

    def test_exclusions_and_resolved_ip_checks(self) -> None:
        policy = PolicyConfig(
            allowed_domains=["example.com"],
            excluded_domains=["admin.example.com"],
            excluded_ips=["203.0.113.50"],
        )
        engine = PolicyEngine(policy)
        res_excl = engine.evaluate(Task(tool_name="http_headers", target="admin.example.com"))
        self.assertEqual(res_excl.status, TaskStatus.REJECTED)

        ok_pub, _ = engine.validator.validate_resolved_ip("93.184.216.34")
        self.assertTrue(ok_pub)
        ok_priv, _ = engine.validator.validate_resolved_ip("127.0.0.1")
        self.assertFalse(ok_priv)
        ok_excl_ip, _ = engine.validator.validate_resolved_ip("203.0.113.50")
        self.assertFalse(ok_excl_ip)

    def test_rejects_expired_or_invalid_authorization(self) -> None:
        from datetime import datetime, timedelta, timezone

        expired_engine = PolicyEngine(
            PolicyConfig(
                allowed_domains=["example.com"],
                authorization_expires_at=datetime.now(timezone.utc) - timedelta(hours=1),
            )
        )
        res = expired_engine.evaluate(Task(tool_name="dns_lookup", target="example.com"))
        self.assertEqual(res.status, TaskStatus.REJECTED)


if __name__ == "__main__":
    unittest.main()
