import io
import json
import logging
import unittest

from abloex.security_logger import (
    JSONSecurityFormatter,
    configure_security_logging,
    log_security_event,
)


class SecurityLoggerTests(unittest.TestCase):
    def test_json_formatter_and_redaction(self):
        stream = io.StringIO()
        configure_security_logging(level=logging.INFO, stream=stream)

        # Clear existing handlers if any
        log_security_event(
            "TEST_EVENT",
            level=logging.WARNING,
            user="alice",
            token="ghp_1234567890abcdefghijklmnopqrstuvwxyz",
            api_key="sk-ant-api03-abcdef1234567890abcdef1234567890",
            secret="super_secret_password_value",
        )

        output = stream.getvalue().strip()
        lines = [line for line in output.split("\n") if line]
        self.assertTrue(lines)
        last_line = lines[-1]
        data = json.loads(last_line)

        self.assertEqual(data["security_event"], "TEST_EVENT")
        self.assertEqual(data["level"], "WARNING")
        self.assertIn("timestamp", data)
        self.assertEqual(data["details"]["user"], "alice")
        # Ensure credentials are automatically redacted
        self.assertEqual(data["details"]["token"], "[REDACTED]")
        self.assertEqual(data["details"]["api_key"], "[REDACTED]")
        self.assertEqual(data["details"]["secret"], "[REDACTED]")

    def test_plain_log_record(self):
        formatter = JSONSecurityFormatter()
        record = logging.LogRecord(
            name="abloex.security",
            level=logging.ERROR,
            pathname=__file__,
            lineno=10,
            msg="System alert occurred",
            args=(),
            exc_info=None,
        )
        formatted = formatter.format(record)
        data = json.loads(formatted)
        self.assertEqual(data["level"], "ERROR")
        self.assertEqual(data["message"], "System alert occurred")
        self.assertNotIn("details", data)


if __name__ == "__main__":
    unittest.main()
