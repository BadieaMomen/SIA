"""Integration & Security Tests for SIA FastAPI Backend, Orchestrator, and Reporting."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient
from pydantic import BaseModel

from sia.api.app import create_app
from sia.database import Base, build_engine, get_session_factory
from sia.models import ImpactLevel, RawFormat
from sia.tools import BaseTool, RawToolOutput, ToolRegistry


class _MockDnsInput(BaseModel):
    target: str


class _MockDnsTool(BaseTool):
    name = "dns_lookup"
    description = "Mock DNS lookup for offline integration tests."
    impact_level = ImpactLevel.PASSIVE
    input_schema = _MockDnsInput

    def execute(self, params: BaseModel) -> RawToolOutput:
        assert isinstance(params, _MockDnsInput)
        payload = {
            "domain": params.target,
            "ips": ["93.184.216.34"],
            "records": {"NS": [f"ns1.{params.target}"], "TXT": []},
        }
        return RawToolOutput(raw_format=RawFormat.JSON, raw_content=json.dumps(payload))


class _MockCtTool(BaseTool):
    name = "subdomain_ct"
    description = "Mock CT lookup for offline integration tests."
    impact_level = ImpactLevel.PASSIVE
    input_schema = _MockDnsInput

    def execute(self, params: BaseModel) -> RawToolOutput:
        assert isinstance(params, _MockDnsInput)
        payload = {
            "domain": params.target,
            "source": "mock_ct",
            "subdomains": [f"api.{params.target}"],
        }
        return RawToolOutput(raw_format=RawFormat.JSON, raw_content=json.dumps(payload))


class TestApiAndEndToEnd(unittest.TestCase):
    """End-to-end API, policy enforcement, evidence integrity, and reporting tests."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        tmp_path = Path(self._tmpdir.name)
        db_url = f"sqlite:///{tmp_path / 'test_sia.db'}"
        self.engine = build_engine(db_url)
        Base.metadata.create_all(bind=self.engine)
        self.sf = get_session_factory(db_url)

        registry = ToolRegistry()
        registry.register(_MockDnsTool())
        registry.register(_MockCtTool())

        app = create_app(
            session_factory=self.sf,
            evidence_dir=tmp_path / "evidence",
            registry=registry,
            run_scans_inline=True,
        )
        self.client = TestClient(app)

    def tearDown(self) -> None:
        self.client.close()
        self.engine.dispose()
        self.sf.kw["bind"].dispose()
        self._tmpdir.cleanup()

    def test_full_engagement_scan_finding_evidence_report_flow(self) -> None:
        # 1. Health check
        r_health = self.client.get("/api/health")
        self.assertEqual(r_health.status_code, 200)
        self.assertEqual(r_health.json()["status"], "ok")

        # 2. Create Engagement & Scope (example.com)
        r_eng = self.client.post(
            "/api/engagements",
            json={
                "name": "Lab Assessment",
                "client_name": "Example Corp",
                "authorization_ref": "AUTH-2026-001",
                "authorization_status": "approved",
                "allow_active_scans": False,
            },
        )
        self.assertEqual(r_eng.status_code, 200)
        eng_id = r_eng.json()["id"]

        self.client.post(
            f"/api/engagements/{eng_id}/scopes",
            json={"target_type": "domain", "value": "example.com"},
        )
        self.client.post(
            f"/api/engagements/{eng_id}/exclusions",
            json={"target_type": "domain", "value": "excluded.example.com", "reason": "Out of scope"},
        )

        # 3. Security checks: reject out-of-scope, excluded, and active scan when disabled
        r_oos = self.client.post(
            "/api/scans",
            json={"engagement_id": eng_id, "profile_id": "passive-recon", "target": "unauthorized.org"},
        )
        self.assertEqual(r_oos.status_code, 403)

        r_excl = self.client.post(
            "/api/scans",
            json={"engagement_id": eng_id, "profile_id": "passive-recon", "target": "excluded.example.com"},
        )
        self.assertEqual(r_excl.status_code, 403)

        r_active = self.client.post(
            "/api/scans",
            json={"engagement_id": eng_id, "profile_id": "safe_tcp_baseline", "target": "example.com"},
        )
        self.assertEqual(r_active.status_code, 403)

        # 4. Run authorized passive-recon scan inline
        r_scan = self.client.post(
            "/api/scans",
            json={"engagement_id": eng_id, "profile_id": "passive-recon", "target": "example.com"},
        )
        self.assertEqual(r_scan.status_code, 200)
        self.assertEqual(r_scan.json()["status"], "completed")
        scan_id = r_scan.json()["id"]

        r_scan_det = self.client.get(f"/api/scans/{scan_id}")
        self.assertEqual(r_scan_det.status_code, 200)
        self.assertEqual(len(r_scan_det.json()["executions"]), 2)

        # 5. Verify Evidence & SHA-256 integrity
        r_ev = self.client.get(f"/api/evidence?engagement_id={eng_id}")
        self.assertEqual(r_ev.status_code, 200)
        ev_list = r_ev.json()
        self.assertEqual(len(ev_list), 2)
        ev_id = ev_list[0]["id"]

        r_verify = self.client.post(f"/api/evidence/{ev_id}/verify")
        self.assertEqual(r_verify.status_code, 200)
        self.assertTrue(r_verify.json()["integrity_valid"])

        # 6. Verify Finding created, update lifecycle, add remediation & retest
        r_findings = self.client.get(f"/api/findings?engagement_id={eng_id}")
        self.assertEqual(r_findings.status_code, 200)
        findings = r_findings.json()
        self.assertGreaterEqual(len(findings), 1)
        find_id = findings[0]["id"]

        self.client.patch(
            f"/api/findings/{find_id}",
            json={"status": "in_progress", "validation_status": "confirmed", "reason": "Verified"},
        )
        self.client.post(f"/api/findings/{find_id}/remediation", json={"note": "Add SPF TXT record"})
        self.client.post(f"/api/findings/{find_id}/retest", json={"outcome": "pending"})

        # 7. Global search & reports (JSON, CSV, HTML)
        r_search = self.client.get("/api/search?q=example.com")
        self.assertEqual(r_search.status_code, 200)
        self.assertGreaterEqual(len(r_search.json()["assets"]), 1)

        r_rep_json = self.client.get(f"/api/engagements/{eng_id}/report?format=json")
        self.assertEqual(r_rep_json.status_code, 200)
        self.assertIn("coverage", r_rep_json.json())

        r_rep_csv = self.client.get(f"/api/engagements/{eng_id}/report?format=csv")
        self.assertEqual(r_rep_csv.status_code, 200)
        self.assertIn("Title", r_rep_csv.text)

        r_rep_html = self.client.get(f"/api/engagements/{eng_id}/report?format=html")
        self.assertEqual(r_rep_html.status_code, 200)
        self.assertIn('dir="rtl"', r_rep_html.text)


if __name__ == "__main__":
    unittest.main()
