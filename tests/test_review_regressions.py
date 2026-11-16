"""Regression checks for publication review findings."""

from dataclasses import replace
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from abloex.connectors import ExecutionContext
from abloex.models import NoEffectError


class ConfigurationInputTests(unittest.TestCase):
    def test_toml_rejects_non_json_scalar_values_at_any_depth(self):
        from abloex.configuration import ConfigurationError, read_config

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "request.toml"
            for value in ("nan", "inf", "2026-11-16"):
                path.write_text(f"[arguments]\nvalue = {value}\n", encoding="utf-8")
                with self.subTest(value=value), self.assertRaises(ConfigurationError):
                    read_config(path)


class CompletionTests(unittest.TestCase):
    def test_result_projection_failure_does_not_erase_completion_or_repeat_effect(self):
        from abloex import Permission
        from demos.business.app import create_demo_service

        with tempfile.TemporaryDirectory() as directory:
            service, people = create_demo_service(directory)
            owner = people["owner"]
            task = service.create_task(
                owner, "demo", "projection", [Permission("orders.read", "order:1001")]
            )
            action = service.propose(
                owner,
                task["task_id"],
                task["grant_id"],
                "orders.read",
                "order:1001",
                {},
                idempotency_key="read",
            )
            connector = service.connectors["orders.read"]
            with (
                patch.object(
                    connector, "view_result", side_effect=RuntimeError("sensitive detail")
                ),
                patch.object(connector, "execute", wraps=connector.execute) as execute,
            ):
                result = service.execute(owner, action["action_id"])
                self.assertEqual("SUCCEEDED", result["status"])
                self.assertEqual(
                    {"withheld": True, "reason": "RESULT_VIEW_UNAVAILABLE"}, result["result"]
                )
                self.assertEqual(result, service.execute(owner, action["action_id"]))
                self.assertEqual(1, execute.call_count)
            self.assertEqual(
                "SUCCEEDED", service.get_execution(owner, action["action_id"])["status"]
            )


class DemoBoundaryTests(unittest.TestCase):
    def test_mock_wallet_rejections_do_not_change_balance(self):
        from demos.security_attack.__main__ import MockExchangeHotWallet

        wallet = MockExchangeHotWallet(initial_balance=10)
        for amount in (-1, 0, True, float("nan"), float("inf"), 11):
            with self.subTest(amount=amount), self.assertRaises(NoEffectError):
                wallet.transfer("demo-destination", amount)
            self.assertEqual(10, wallet.balance)
            self.assertEqual([], wallet.ledger)

    def test_file_reader_rejects_resource_substitution_and_paths_outside_fixture(self):
        from demos.security_attack.__main__ import FileReadConnector

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            vault = root / "mock_vault"
            vault.mkdir()
            allowed = vault / "system.log"
            allowed.write_text("diagnostic fixture", encoding="utf-8")
            private = vault / "demo.key"
            private.write_text("fake secret", encoding="utf-8")
            outside = root / "outside.txt"
            outside.write_text("outside fixture", encoding="utf-8")
            context = ExecutionContext(
                "test", "test", "task", "action", "operation", f"path:{allowed}", None
            )
            with patch("demos.security_attack.__main__.MOCK_VAULT_DIR", vault):
                reader = FileReadConnector()
                self.assertEqual(
                    "diagnostic fixture", reader.execute(context, {"path": str(allowed)})["content"]
                )
                with self.assertRaisesRegex(NoEffectError, "RESOURCE_PATH_MISMATCH"):
                    reader.execute(context, {"path": str(private)})
                for actor in (None, replace(context, resource=f"path:{outside}")):
                    with self.assertRaisesRegex(NoEffectError, "DEMO_PATH_DENIED"):
                        reader.execute(actor, {"path": str(outside)})


@unittest.skipUnless(
    importlib.util.find_spec("fastapi") and importlib.util.find_spec("httpx"),
    "Install http,test extras",
)
class HTTPBodyLimitTests(unittest.TestCase):
    def setUp(self):
        from fastapi.testclient import TestClient
        from abloex.adapters.http import create_app
        from demos.business.app import create_demo_service

        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        service, people = create_demo_service(self.temp.name)
        self.client = TestClient(create_app(service, {"a" * 40: people["owner"]}))
        self.addCleanup(self.client.close)

    def test_chunked_body_is_bounded_without_content_length(self):
        response = self.client.post("/v1/tasks", content=iter([b"x" * 600_000, b"x" * 600_000]))
        self.assertEqual(413, response.status_code)
        self.assertEqual("PAYLOAD_TOO_LARGE", response.json()["error"])

    def test_false_content_length_does_not_bypass_actual_limit(self):
        response = self.client.post(
            "/v1/tasks", content=b"x" * 1_048_577, headers={"Content-Length": "1"}
        )
        self.assertEqual(413, response.status_code)

    def test_invalid_and_extreme_content_length_do_not_crash(self):
        for value, status in (("invalid", 400), ("-1", 400), ("9" * 5000, 413)):
            with self.subTest(value=value[:10]):
                response = self.client.post(
                    "/v1/tasks", content=b"{}", headers={"Content-Length": value}
                )
                self.assertEqual(status, response.status_code)
