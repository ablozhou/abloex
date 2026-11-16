from pathlib import Path
import tempfile
import unittest

try:
    from fastapi.testclient import TestClient
    from demos.http_gateway import app_factory, run_flow
except ImportError:
    TestClient = None
    from demos.http_gateway import run_flow


@unittest.skipIf(TestClient is None, "Install the http and test extras")
class GovernanceHTTPTests(unittest.TestCase):
    def test_documented_client_with_both_configuration_profiles(self):
        root = Path(__file__).resolve().parents[1]
        for profile in ("enterprise", "personal"):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as directory:
                credentials = {role: role * 40 for role in ("owner", "reviewer", "agent")}
                env = {f"ABLOEX_{role.upper()}_TOKEN": value for role, value in credentials.items()}
                env.update(
                    ABLOEX_STATE_DIR=directory,
                    ABLOEX_POLICY_FILE=str(root / f"config/{profile}.toml"),
                )
                with TestClient(app_factory(env)) as client:

                    def request(role, method, path, body):
                        response = client.request(
                            method,
                            path,
                            json=body,
                            headers={"Authorization": "Bearer " + credentials[role]},
                        )
                        return response.status_code, response.json()

                    result = run_flow(request)
                    self.assertTrue(result["idempotency_verified"])
                    self.assertEqual("SUCCEEDED", result["execution"]["status"])
                    denied = client.post(
                        "/v1/tasks",
                        headers={"Authorization": "Bearer " + credentials["owner"]},
                        json={
                            "project_id": "lab",
                            "title": "No escalation",
                            "permissions": [{"tool": "orders.read", "resource": "order:1001"}],
                        },
                    )
                    self.assertEqual(403, denied.status_code)
