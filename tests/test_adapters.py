import asyncio
import importlib.util
from pathlib import Path
import secrets
import tempfile
import unittest

from abloex import Permission, SecurityError
from demos.business.app import create_demo_service


class AdapterFixture:
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.service, self.people = create_demo_service(self.temp.name)
        self.owner, self.reviewer = self.people["owner"], self.people["reviewer"]
        self.task = self.service.create_task(
            self.owner,
            "demo",
            "Adapter test",
            [Permission("orders.read", "order:1001"), Permission("orders.refund", "order:1001")],
        )

    def proposal(self, *, refund=True):
        return self.service.propose(
            self.owner,
            self.task["task_id"],
            self.task["grant_id"],
            "orders.refund" if refund else "orders.read",
            "order:1001",
            {"amount": 100} if refund else {},
            expected_version=1,
            idempotency_key="proposal",
        )


@unittest.skipUnless(
    importlib.util.find_spec("fastapi") and importlib.util.find_spec("httpx"),
    "HTTP extras unavailable",
)
class HTTPTests(AdapterFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        from fastapi.testclient import TestClient
        from abloex.adapters.http import create_app

        self.token, self.review_token = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        self.client = TestClient(
            create_app(
                self.service,
                {self.token: self.owner, self.review_token: self.reviewer},
                delegates={"executor": self.people["executor"]},
            )
        )
        self.addCleanup(self.client.close)
        self.headers = {"Authorization": "Bearer " + self.token}

    def test_authentication_and_identity_spoofing(self):
        path = "/v1/tasks/" + self.task["task_id"]
        self.assertEqual(401, self.client.get(path).status_code)
        self.assertEqual(
            401, self.client.get(path, headers={"Authorization": "Bearer invalid"}).status_code
        )
        self.assertEqual(200, self.client.get(path, headers=self.headers).status_code)
        body = {
            "project_id": "demo",
            "title": "spoof",
            "permissions": [{"tool": "orders.read", "resource": "order:1001"}],
            "user_id": "admin",
            "tenant_id": "other",
            "roles": ["admin"],
        }
        self.assertEqual(
            422, self.client.post("/v1/tasks", json=body, headers=self.headers).status_code
        )

    def test_http_approval_execution_and_audit(self):
        path = "/v1/tasks/" + self.task["task_id"] + "/actions"
        action = self.client.post(
            path,
            headers=self.headers,
            json={
                "grant_id": self.task["grant_id"],
                "tool": "orders.refund",
                "resource": "order:1001",
                "arguments": {"amount": 100},
                "expected_version": 1,
                "idempotency_key": "http",
            },
        )
        self.assertEqual(201, action.status_code, action.text)
        action = action.json()
        execute_path = "/v1/actions/" + action["action_id"] + "/execute"
        self.assertEqual(403, self.client.post(execute_path, headers=self.headers).status_code)
        approval_path = "/v1/approvals/" + action["approval"]["id"] + "/decision"
        denied = self.client.post(
            approval_path, headers=self.headers, json={"approve": True, "expected_version": 1}
        )
        self.assertEqual(403, denied.status_code)
        approved = self.client.post(
            approval_path,
            headers={"Authorization": "Bearer " + self.review_token},
            json={"approve": True, "expected_version": 1},
        )
        self.assertEqual(200, approved.status_code, approved.text)
        result = self.client.post(execute_path, headers=self.headers)
        self.assertEqual("SUCCEEDED", result.json()["status"])
        self.assertEqual("no-store", result.headers["Cache-Control"])
        self.assertEqual("nosniff", result.headers.get("X-Content-Type-Options"))
        self.assertEqual("DENY", result.headers.get("X-Frame-Options"))
        audit = self.client.get(
            "/v1/tasks/" + self.task["task_id"] + "/events", headers=self.headers
        )
        self.assertTrue(any(event["kind"] == "EXECUTION_FINISHED" for event in audit.json()))
        verify = self.client.get(
            "/v1/tasks/" + self.task["task_id"] + "/verify-audit", headers=self.headers
        )
        self.assertEqual(200, verify.status_code)
        self.assertTrue(verify.json()["valid"])

    def test_oversized_payload_rejected(self):
        huge_headers = dict(self.headers)
        huge_headers["Content-Length"] = "2000000"
        response = self.client.post("/v1/tasks", content=b"x" * 2000000, headers=huge_headers)
        self.assertEqual(413, response.status_code)

    def test_bodies_reject_approval_coercion(self):
        action = self.proposal()
        response = self.client.post(
            "/v1/approvals/" + action["approval"]["id"] + "/decision",
            headers={"Authorization": "Bearer " + self.review_token},
            json={"approve": "true", "expected_version": True},
        )
        self.assertEqual(422, response.status_code)

    def test_delegation_targets_resolved_by_server(self):
        response = self.client.post(
            "/v1/grants/" + self.task["grant_id"] + "/delegations",
            headers=self.headers,
            json={
                "target": "executor",
                "permissions": [{"tool": "orders.read", "resource": "order:1001"}],
                "max_calls": 1,
                "max_units": 0,
            },
        )
        self.assertEqual(201, response.status_code, response.text)


@unittest.skipUnless(importlib.util.find_spec("mcp"), "MCP extra unavailable")
class MCPTests(AdapterFixture, unittest.TestCase):
    def test_tools_fixed_identity_and_no_approval_endpoint(self):
        from abloex.adapters.mcp import create_stdio_server

        server = create_stdio_server(self.service, self.owner)
        tools = asyncio.run(server.list_tools())
        self.assertEqual(
            {"propose_action", "action_status", "execute_action"}, {t.name for t in tools}
        )
        for tool in tools:
            self.assertNotIn("principal", tool.input_schema.get("properties", {}))
        action = self.proposal(refund=False)
        result = asyncio.run(server.call_tool("execute_action", {"action_id": action["action_id"]}))
        self.assertFalse(result.is_error)
        self.assertIn("SUCCEEDED", result.model_dump_json())

    def test_mcp_cannot_approve_mutation(self):
        from abloex.adapters.mcp import create_stdio_server

        server = create_stdio_server(self.service, self.owner)
        action = self.proposal()
        from mcp.server.mcpserver.exceptions import ToolError

        async def call():
            with self.assertRaises(ToolError) as raised:
                await server.call_tool("execute_action", {"action_id": action["action_id"]})
            self.assertIn("APPROVAL_REQUIRED", str(raised.exception))

        asyncio.run(call())


@unittest.skipUnless(importlib.util.find_spec("langgraph"), "LangGraph extra unavailable")
class LangGraphTests(AdapterFixture, unittest.TestCase):
    def test_forged_resume_is_not_approval(self):
        from abloex.adapters.langgraph import build_action_graph
        from langgraph.checkpoint.memory import InMemorySaver
        from langgraph.types import Command

        action = self.proposal()
        graph = build_action_graph(self.service, self.owner, InMemorySaver())
        config = {"configurable": {"thread_id": "forged-resume"}}
        state = graph.invoke({"action_id": action["action_id"]}, config)
        self.assertIn("__interrupt__", state)
        with self.assertRaises(SecurityError) as raised:
            graph.invoke(Command(resume={"approved": True}), config)
        self.assertEqual("APPROVAL_REQUIRED", raised.exception.code)

    def test_sqlite_checkpoint_restart_then_external_approval(self):
        from abloex.adapters.langgraph import build_action_graph
        from langgraph.checkpoint.sqlite import SqliteSaver
        from langgraph.types import Command

        action = self.proposal()
        checkpoint_path = str(Path(self.temp.name) / "graph.sqlite")
        config = {"configurable": {"thread_id": "durable-review"}}
        with SqliteSaver.from_conn_string(checkpoint_path) as checkpointer:
            graph = build_action_graph(self.service, self.owner, checkpointer)
            state = graph.invoke({"action_id": action["action_id"]}, config)
            self.assertIn("__interrupt__", state)
        self.service.decide_approval(
            self.reviewer, action["approval"]["id"], approve=True, expected_version=1
        )
        with SqliteSaver.from_conn_string(checkpoint_path) as checkpointer:
            restarted = build_action_graph(self.service, self.owner, checkpointer)
            state = restarted.invoke(Command(resume={"reviewed": True}), config)
            self.assertEqual("SUCCEEDED", state["execution"]["status"])
        self.assertEqual(9900, state["execution"]["result"]["balance"])
