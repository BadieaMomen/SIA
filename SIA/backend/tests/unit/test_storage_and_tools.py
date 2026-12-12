"""Unit tests for EvidenceStore, BaseTool, and ToolRegistry."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from pydantic import BaseModel, ValidationError

from sia.models import ImpactLevel, RawFormat
from sia.storage import EvidenceStore
from sia.tools import BaseTool, RawToolOutput, ToolRegistry


class _EchoInput(BaseModel):
    target: str


class _EchoTool(BaseTool):
    name = "echo_test"
    description = "Simple test tool returning JSON."
    impact_level = ImpactLevel.PASSIVE
    input_schema = _EchoInput

    def execute(self, params: BaseModel) -> RawToolOutput:
        assert isinstance(params, _EchoInput)
        return RawToolOutput(
            raw_format=RawFormat.JSON,
            raw_content=f'{{"target": "{params.target}"}}',
        )


class TestStorageAndTools(unittest.TestCase):
    """Verify immutable evidence storage and tool registry behavior."""

    def test_evidence_store_saves_and_detects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            store = EvidenceStore(Path(tmpdir))
            ev = store.save(
                task_id="task_1",
                source_tool="dns_lookup",
                target="roknnethal.com",
                raw_format=RawFormat.TEXT,
                raw_content="NS: ns1.example.net",
            )
            self.assertTrue(Path(ev.storage_uri).exists())
            self.assertTrue(store.verify_integrity(ev))

            # Simulate tampering with the raw file on disk
            Path(ev.storage_uri).write_text("TAMPERED", encoding="utf-8")
            self.assertFalse(store.verify_integrity(ev))

    def test_tool_registry_and_input_validation(self) -> None:
        registry = ToolRegistry()
        tool = _EchoTool()
        registry.register(tool)

        # Duplicate registration must fail
        with self.assertRaises(ValueError):
            registry.register(tool)

        # Unregistered tool lookup must fail
        with self.assertRaises(KeyError):
            registry.get("unknown_tool")

        # Valid input executes cleanly
        fetched = registry.get("echo_test")
        params = fetched.validate_input({"target": "roknnethal.com"})
        output = fetched.execute(params)
        self.assertEqual(output.raw_format, RawFormat.JSON)
        self.assertIn("roknnethal.com", output.raw_content)

        # Missing required field fails Pydantic validation
        with self.assertRaises(ValidationError):
            fetched.validate_input({})

        catalog = registry.list_tools()
        self.assertEqual(len(catalog), 1)
        self.assertEqual(catalog[0]["name"], "echo_test")


if __name__ == "__main__":
    unittest.main()
