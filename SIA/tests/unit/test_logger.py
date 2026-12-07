"""Unit tests for structured JSON logging and secret redaction."""

from __future__ import annotations

import json
import logging
import unittest

from sia.observability.logger import JsonFormatter, redact_secrets


class TestLogger(unittest.TestCase):
    """Verify JSON formatting and secret masking."""

    def test_redact_secrets_masks_tokens_and_keys(self) -> None:
        raw = "Authorization: Bearer secret-jwt-token api_key=abc12345 password=my_pass"
        masked = redact_secrets(raw)
        self.assertNotIn("secret-jwt-token", masked)
        self.assertNotIn("abc12345", masked)
        self.assertNotIn("my_pass", masked)
        self.assertIn("[REDACTED]", masked)

    def test_json_formatter_outputs_valid_json_and_redacts_context(self) -> None:
        formatter = JsonFormatter()
        record = logging.LogRecord(
            name="sia.test",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="Executing scan with token=supersecret",
            args=(),
            exc_info=None,
        )
        record.extra_fields = {
            "target": "example.com",
            "api_key": "should_not_appear",
            "nested": {"password": "hidden_value"},
        }
        rendered = formatter.format(record)
        parsed = json.loads(rendered)

        self.assertEqual(parsed["level"], "INFO")
        self.assertEqual(parsed["context"]["target"], "example.com")
        self.assertEqual(parsed["context"]["api_key"], "[REDACTED]")
        self.assertEqual(parsed["context"]["nested"]["password"], "[REDACTED]")
        self.assertNotIn("supersecret", parsed["message"])


if __name__ == "__main__":
    unittest.main()
