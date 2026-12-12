"""Policy Engine and Scope Validator for SIA.

Purpose:
    Acts as a non-bypassable security gate before any tool is executed.
    Enforces:
    - Explicit allowlists (domains and IPs/CIDRs). Default is DENY.
    - Explicit scope exclusions (exclusions always override allowlists).
    - Authorization validity and expiration checks.
    - Operational limits (max_steps, passive/low_impact vs active).
    - Resolved IP validation to prevent SSRF / DNS rebinding to private networks.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from sia.models import ImpactLevel, Task, TaskStatus
from sia.observability import get_logger

logger = get_logger("sia.safety.policy")


class PolicyConfig(BaseModel):
    """Defines the authorized scope and execution boundaries for a scan session."""

    allowed_domains: list[str] = Field(default_factory=list)
    allowed_ips: list[str] = Field(default_factory=list)
    excluded_domains: list[str] = Field(default_factory=list)
    excluded_ips: list[str] = Field(default_factory=list)
    allow_active_scans: bool = False
    allow_low_impact_scans: bool = True
    authorization_valid: bool = True
    authorization_expires_at: datetime | None = None
    max_steps: int = Field(default=10, ge=1)


class ScopeValidator:
    """Validates whether a target belongs to the explicitly authorized scope."""

    def __init__(self, policy: PolicyConfig) -> None:
        self._allowed_domains = [d.strip().lower().lstrip(".") for d in policy.allowed_domains if d.strip()]
        self._excluded_domains = [d.strip().lower().lstrip(".") for d in policy.excluded_domains if d.strip()]
        self._allowed_networks = [
            ipaddress.ip_network(ip.strip(), strict=False)
            for ip in policy.allowed_ips
            if ip.strip()
        ]
        self._excluded_networks = [
            ipaddress.ip_network(ip.strip(), strict=False)
            for ip in policy.excluded_ips
            if ip.strip()
        ]

    @staticmethod
    def extract_host(target: str) -> str:
        """Normalize a target string (domain, IP, or URL) into a lowercase host."""
        cleaned = target.strip().lower()
        if "://" in cleaned:
            parsed = urlparse(cleaned)
            return (parsed.hostname or "").lower()
        if ":" in cleaned and not cleaned.startswith("["):
            parts = cleaned.split(":")
            if len(parts) == 2:
                return parts[0]
        return cleaned.strip("[]")

    def is_target_allowed(self, target: str) -> tuple[bool, str]:
        """Return (True, reason) if target is in allowlist and not excluded."""
        host = self.extract_host(target)
        if not host:
            return False, "Target host is empty or invalid."

        # 1. Check IP allowlist & exclusions
        try:
            ip_obj = ipaddress.ip_address(host)
            for excl_net in self._excluded_networks:
                if ip_obj in excl_net:
                    return False, f"IP '{host}' is explicitly excluded by scope policy."
            for network in self._allowed_networks:
                if ip_obj in network:
                    return True, f"IP '{host}' matched allowed network '{network}'."
            return False, f"IP '{host}' is not in the authorized IP allowlist."
        except ValueError:
            pass

        # 2. Check domain exclusions first (exclusions always override allowlist)
        for excl_domain in self._excluded_domains:
            if host == excl_domain or host.endswith(f".{excl_domain}"):
                return False, f"Domain '{host}' is explicitly excluded by scope policy."

        # 3. Check domain allowlist
        for domain in self._allowed_domains:
            if host == domain or host.endswith(f".{domain}"):
                return True, f"Domain '{host}' matched allowed domain '{domain}'."

        return False, f"Domain '{host}' is outside the authorized scope."

    def validate_resolved_ip(self, ip_str: str) -> tuple[bool, str]:
        """Verify a DNS-resolved IP is not excluded or an unauthorized private/loopback IP."""
        try:
            ip_obj = ipaddress.ip_address(ip_str.strip())
        except ValueError:
            return False, f"Invalid resolved IP '{ip_str}'."

        for excl_net in self._excluded_networks:
            if ip_obj in excl_net:
                return False, f"Resolved IP '{ip_str}' is in excluded network '{excl_net}'."

        # If explicitly listed in allowed_ips, allow even if private/local lab IP
        for network in self._allowed_networks:
            if ip_obj in network:
                return True, f"Resolved IP '{ip_str}' matched allowed network '{network}'."

        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved:
            return False, f"Resolved IP '{ip_str}' is private/internal and not explicitly in allowed_ips."

        return True, f"Resolved public IP '{ip_str}' passed safety check."


class PolicyEngine:
    """Evaluates proposed Tasks before the Executor is allowed to run them."""

    def __init__(self, policy: PolicyConfig) -> None:
        self._policy = policy
        self._validator = ScopeValidator(policy)

    @property
    def validator(self) -> ScopeValidator:
        return self._validator

    def evaluate(self, task: Task, current_step_count: int = 0) -> Task:
        """Check authorization, scope, step limits, and impact level."""
        if not self._policy.authorization_valid:
            return self._reject(task, "Engagement authorization is not active/approved.")

        if self._policy.authorization_expires_at is not None:
            now = datetime.now(timezone.utc)
            exp = self._policy.authorization_expires_at
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if now > exp:
                return self._reject(task, "Engagement authorization has expired.")

        if current_step_count >= self._policy.max_steps:
            return self._reject(
                task,
                f"Step limit reached ({current_step_count}/{self._policy.max_steps}).",
            )

        allowed, scope_reason = self._validator.is_target_allowed(task.target)
        if not allowed:
            return self._reject(task, scope_reason)

        if task.impact_level == ImpactLevel.LOW_IMPACT and not self._policy.allow_low_impact_scans:
            return self._reject(task, "Low-impact active checks are disabled by policy.")

        if task.impact_level == ImpactLevel.ACTIVE and not self._policy.allow_active_scans:
            return self._reject(
                task,
                "Active scans are disabled by policy (explicit approval required).",
            )

        approved = task.model_copy(
            update={"status": TaskStatus.APPROVED, "policy_reason": scope_reason}
        )
        logger.info(
            "Task approved by policy engine",
            extra={
                "extra_fields": {
                    "task_id": approved.task_id,
                    "tool": approved.tool_name,
                    "target": approved.target,
                    "reason": scope_reason,
                }
            },
        )
        return approved

    @staticmethod
    def _reject(task: Task, reason: str) -> Task:
        rejected = task.model_copy(
            update={"status": TaskStatus.REJECTED, "policy_reason": reason}
        )
        logger.warning(
            "Task rejected by policy engine",
            extra={
                "extra_fields": {
                    "task_id": rejected.task_id,
                    "tool": rejected.tool_name,
                    "target": rejected.target,
                    "reason": reason,
                }
            },
        )
        return rejected
