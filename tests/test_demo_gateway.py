"""Configuration errors must neither start the demo nor disclose credentials."""

import contextlib
import importlib.util
import io
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import patch


@unittest.skipUnless(
    importlib.util.find_spec("fastapi") and importlib.util.find_spec("uvicorn"),
    "Gateway extras unavailable",
)
class GatewayConfigurationTests(unittest.TestCase):
    def tokens(self):
        return {
            name: secrets.token_urlsafe(32)
            for name in ("ABLOEX_OWNER_TOKEN", "ABLOEX_REVIEWER_TOKEN", "ABLOEX_AGENT_TOKEN")
        }

    def test_missing_settings_report_all_names_before_creating_state(self):
        from demos.http_gateway import app_factory, GatewayConfigurationError, TOKEN_ROLES

        with patch("demos.http_gateway.create_demo_service") as create_service:
            with self.assertRaises(GatewayConfigurationError) as raised:
                app_factory({})
            create_service.assert_not_called()
        for name in TOKEN_ROLES:
            self.assertIn(name, str(raised.exception))

    def test_duplicate_credentials_are_rejected_without_disclosure(self):
        from demos.http_gateway import app_factory, GatewayConfigurationError

        tokens = self.tokens()
        tokens["ABLOEX_AGENT_TOKEN"] = tokens["ABLOEX_OWNER_TOKEN"]
        with patch("demos.http_gateway.create_demo_service") as create_service:
            with self.assertRaises(GatewayConfigurationError) as raised:
                app_factory(tokens)
            create_service.assert_not_called()
        for value in tokens.values():
            self.assertNotIn(value, str(raised.exception))

    def test_short_blank_and_whitespace_tokens_fail_closed(self):
        from demos.http_gateway import load_tokens, GatewayConfigurationError

        for invalid in ("", "   ", "short-secret", "a" * 32 + "\n", "a" * 16 + " " + "b" * 16):
            with self.subTest(value_length=len(invalid)):
                with self.assertRaises(GatewayConfigurationError):
                    load_tokens({**self.tokens(), "ABLOEX_OWNER_TOKEN": invalid})

    def test_command_explains_missing_settings_without_traceback(self):
        from demos.http_gateway import main

        output = io.StringIO()
        with (
            patch.dict("os.environ", {}, clear=True),
            patch("demos.http_gateway.uvicorn.run") as run,
        ):
            with contextlib.redirect_stderr(output):
                self.assertEqual(2, main())
            run.assert_not_called()
        self.assertIn("ABLOEX_OWNER_TOKEN", output.getvalue())
        self.assertIn("README.md", output.getvalue())
        self.assertNotIn("Traceback", output.getvalue())

    @unittest.skipUnless(importlib.util.find_spec("httpx"), "HTTP test client unavailable")
    def test_configured_gateway_preserves_role_separation(self):
        from fastapi.testclient import TestClient
        from demos.http_gateway import app_factory

        tokens = self.tokens()
        with tempfile.TemporaryDirectory() as directory:
            state_dir = Path(directory) / "demo-state"
            app = app_factory({**tokens, "ABLOEX_STATE_DIR": str(state_dir)})
            with TestClient(app) as client:
                body = {
                    "project_id": "demo",
                    "title": "Configured demo",
                    "permissions": [{"tool": "orders.read", "resource": "order:1001"}],
                }
                for name, expected in (
                    ("ABLOEX_OWNER_TOKEN", 201),
                    ("ABLOEX_AGENT_TOKEN", 403),
                    ("ABLOEX_REVIEWER_TOKEN", 403),
                ):
                    response = client.post(
                        "/v1/tasks", json=body, headers={"Authorization": "Bearer " + tokens[name]}
                    )
                    self.assertEqual(expected, response.status_code, response.text)
            self.assertTrue((state_dir / "state.sqlite").is_file())
