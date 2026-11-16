import json
from pathlib import Path
import tempfile
import time
import unittest

from abloex import Permission, SecurityError
from abloex.configuration import ConfiguredPolicy
from abloex.governance import DataExport, Destination, MemoryRead, MemoryWrite
from demos.business.app import create_demo_service

ROOT = Path(__file__).resolve().parents[1]


class IdentityTests(unittest.TestCase):
    def setUp(self):
        try:
            import jwt
            from abloex.plugins.identity import JWTAuthenticator
        except ImportError:
            self.skipTest("Install identity extra")
        from cryptography.hazmat.primitives.asymmetric import rsa

        self.jwt = jwt
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.service, self.people = create_demo_service(
            self.temp.name, policy_path=ROOT / "config/enterprise.toml"
        )
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key()))
        self.jwk.update(kid="k1", alg="RS256")
        self.auth = JWTAuthenticator(
            issuer="https://issuer.example",
            audience="abloex",
            jwks={"keys": [self.jwk]},
            bindings={("employee-1", "trusted-cli"): "owner"},
            policy_provider=lambda: self.service.policy,
            store=self.service.store,
        )

    def token(self, **changes):
        now = int(time.time())
        claims = dict(
            iss="https://issuer.example",
            aud="abloex",
            sub="employee-1",
            azp="trusted-cli",
            iat=now,
            exp=now + 600,
            jti="token-1",
        )
        claims.update(changes)
        return self.jwt.encode(claims, self.key, algorithm="RS256", headers={"kid": "k1"})

    def test_signature_claims_expiry_and_workload_binding(self):
        self.assertEqual(
            self.people["owner"], self.auth.authenticate(self.token(roles=["admin"], tenant="evil"))
        )
        for changes in (
            {"aud": "other"},
            {"iss": "https://evil.example"},
            {"azp": "agent-cli"},
            {"sub": "unknown"},
            {"exp": int(time.time()) - 100},
            {"iat": True},
            {"jti": ""},
            {"exp": int(time.time()) + 3600},
            {"client_id": "other"},
        ):
            with (
                self.subTest(changes=changes),
                self.assertRaisesRegex(SecurityError, "AUTHENTICATION_FAILED"),
            ):
                self.auth.authenticate(self.token(**changes))
        token = self.token()
        tampered = token.split(".")
        tampered[1] = self.jwt.utils.base64url_encode(b'{"sub":"admin"}').decode()
        with self.assertRaises(SecurityError):
            self.auth.authenticate(".".join(tampered))

    def test_revocation_rotation_and_directory_disable(self):
        token = self.token()
        self.auth.revoke("token-1", expires=time.time() + 600)
        with self.assertRaises(SecurityError):
            self.auth.authenticate(token)
        self.assertEqual(self.people["owner"], self.auth.authenticate(self.token(jti="new")))
        self.auth.replace_keys({"keys": [{**self.jwk, "kid": "k2"}]})
        with self.assertRaises(SecurityError):
            self.auth.authenticate(self.token(jti="new"))
        self.auth.replace_keys({"keys": [self.jwk]})
        document = self.service.policy.document()
        document["users"][0]["enabled"] = False
        self.service.policy = ConfiguredPolicy(document)
        with self.assertRaises(SecurityError):
            self.auth.authenticate(self.token(jti="new"))

    def test_http_authentication_with_jwt_and_revoke(self):
        try:
            from fastapi.testclient import TestClient
            from abloex.adapters.http import create_app
        except ImportError:
            self.skipTest("Install http,test extras")
        with TestClient(create_app(self.service, authenticator=self.auth)) as client:
            header = {"Authorization": "Bearer " + self.token()}
            body = {
                "project_id": "demo",
                "title": "JWT task",
                "permissions": [{"tool": "orders.read", "resource": "order:1001"}],
            }
            self.assertEqual(201, client.post("/v1/tasks", json=body, headers=header).status_code)
            self.auth.revoke("token-1", expires=time.time() + 600)
            self.assertEqual(401, client.post("/v1/tasks", json=body, headers=header).status_code)


class DataTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.service, self.people = create_demo_service(
            self.temp.name, policy_path=ROOT / "config/enterprise.toml"
        )
        self.owner = self.people["owner"]
        self.sent = []
        document = self.service.policy.document()
        document["resources"].append(
            {
                "id": "memory:customer",
                "project_id": "demo",
                "type": "memory",
                "attributes": {"classification": "internal"},
            }
        )
        tools = [
            ("data.export", "order:1001"),
            ("memory.write", "memory:customer"),
            ("memory.read", "memory:customer"),
        ]
        for workload in document["workloads"]:
            if workload["id"] == "cli":
                workload["actions"] += [t for t, _ in tools]
                workload["permissions"] += [{"tool": t, "resource": r} for t, r in tools]
        for role in document["roles"]:
            if "tasks.create" in role["actions"]:
                role["actions"] += [t for t, _ in tools]
        for tool, resource in tools:
            document["policies"].append(
                {
                    "id": tool,
                    "effect": "allow",
                    "actions": [tool],
                    "resource_ids": [resource],
                    "scope": {"kind": "project", "id": "demo"},
                }
            )
        document["disclosures"] = [
            {
                "id": "order-report",
                "resource_id": "order:1001",
                "sender_id": "owner",
                "recipient_id": "reviewer",
                "destination": "finance",
                "fields": ["balance"],
            },
            {
                "id": "memory-self",
                "resource_id": "memory:customer",
                "sender_id": "owner",
                "recipient_id": "owner",
                "destination": "memory.read",
                "fields": ["summary"],
            },
        ]
        self.document = document
        self.service.policy = ConfiguredPolicy(document)
        policy_provider = lambda: self.service.policy
        self.export = DataExport(
            policy_provider=policy_provider,
            loaders={
                ("local", "demo", "order:1001"): lambda ctx: {
                    "balance": 10000,
                    "password": "NEVER-EXPORT",
                }
            },
            destinations={
                "finance": Destination(
                    lambda who, data, key: self.sent.append((who, data, key)),
                    frozenset({"internal"}),
                )
            },
        )
        self.service.connectors.update(
            {
                c.tool_id: c
                for c in (
                    self.export,
                    MemoryWrite(self.service.store),
                    MemoryRead(self.service.store, policy_provider=policy_provider),
                )
            }
        )
        self.task = self.service.create_task(
            self.owner, "demo", "data", [Permission(t, r) for t, r in tools]
        )
        self.index = 0

    def execute(self, tool, resource, args, expected=None):
        self.index += 1
        action = self.service.propose(
            self.owner,
            self.task["task_id"],
            self.task["grant_id"],
            tool,
            resource,
            args,
            idempotency_key=str(self.index),
            expected_version=expected,
        )
        return self.service.execute(self.owner, action["action_id"])

    def test_destination_recipient_and_fields_are_enforced(self):
        good = self.execute(
            "data.export", "order:1001", {"recipient": "reviewer", "destination": "finance"}
        )
        self.assertEqual("SUCCEEDED", good["status"])
        self.assertEqual({"balance": 10000}, self.sent[0][1])
        for args in (
            {"recipient": "owner", "destination": "finance"},
            {"recipient": "reviewer", "destination": "evil-url"},
        ):
            result = self.execute("data.export", "order:1001", args)
            self.assertEqual("FAILED", result["status"])
            self.assertEqual("DATA_DISCLOSURE_DENIED", result["result"]["reason"])
        self.assertEqual(1, len(self.sent))
        self.document["resources"][0]["attributes"]["classification"] = "restricted"
        self.service.policy = ConfiguredPolicy(self.document)
        self.assertEqual(
            "FAILED",
            self.execute(
                "data.export", "order:1001", {"recipient": "reviewer", "destination": "finance"}
            )["status"],
        )

    def test_memory_requires_exact_resource_version_and_field_acl(self):
        self.assertEqual(
            "SUCCEEDED",
            self.execute(
                "memory.write",
                "memory:customer",
                {"content": {"summary": "ok", "private": "hidden"}},
            )["status"],
        )
        result = self.execute("memory.read", "memory:customer", {"recipient": "owner"})
        self.assertEqual({"summary": "ok"}, result["result"]["content"])
        self.assertEqual(
            "FAILED",
            self.execute("memory.read", "memory:customer", {"recipient": "reviewer"})["status"],
        )
        self.assertEqual(
            "FAILED",
            self.execute("memory.write", "memory:customer", {"content": {"summary": "overwrite"}})[
                "status"
            ],
        )
        self.assertEqual(
            "SUCCEEDED",
            self.execute(
                "memory.write", "memory:customer", {"content": {"summary": "v2"}}, expected=1
            )["status"],
        )
        with self.assertRaises(SecurityError):
            self.execute("memory.read", "memory:another-project", {"recipient": "owner"})

    def test_disclosure_changes_invalidate_prepared_permit(self):
        action = self.service.propose(
            self.owner,
            self.task["task_id"],
            self.task["grant_id"],
            "data.export",
            "order:1001",
            {"recipient": "reviewer", "destination": "finance"},
            idempotency_key="pending",
        )
        permit = self.service.prepare(self.owner, action["action_id"])["permit"]
        self.document["disclosures"] = []
        self.service.policy = ConfiguredPolicy(self.document)
        with self.assertRaisesRegex(SecurityError, "POLICY_CHANGED"):
            self.service.dispatch(self.owner, permit)
        self.assertEqual([], self.sent)

    def test_disabled_unrelated_sender_does_not_shadow_an_allowed_rule(self):
        self.document["users"].append({"id": "disabled-person", "enabled": False})
        self.document["identities"].append(
            {"id": "disabled-sender", "user_id": "disabled-person", "workload_id": "cli"}
        )
        self.document["disclosures"].insert(
            0,
            {
                **self.document["disclosures"][0],
                "id": "unrelated-sender",
                "sender_id": "disabled-sender",
            },
        )
        self.service.policy = ConfiguredPolicy(self.document)
        result = self.execute(
            "data.export", "order:1001", {"recipient": "reviewer", "destination": "finance"}
        )
        self.assertEqual("SUCCEEDED", result["status"])
        self.assertEqual(1, len(self.sent))

    def test_memory_body_and_cached_reads_do_not_bypass_disclosure(self):
        action = self.service.propose(
            self.owner,
            self.task["task_id"],
            self.task["grant_id"],
            "memory.write",
            "memory:customer",
            {"content": {"summary": "limited", "private": "NEVER-SHARE"}},
            idempotency_key="write",
        )
        self.assertNotIn(
            "NEVER-SHARE",
            repr(self.service.get_action(self.people["reviewer"], action["action_id"])),
        )
        self.service.execute(self.owner, action["action_id"])
        read = self.service.propose(
            self.owner,
            self.task["task_id"],
            self.task["grant_id"],
            "memory.read",
            "memory:customer",
            {"recipient": "owner"},
            idempotency_key="read",
        )
        self.assertEqual(
            {"summary": "limited"},
            self.service.execute(self.owner, read["action_id"])["result"]["content"],
        )
        self.assertTrue(
            self.service.get_execution(self.people["reviewer"], read["action_id"])["result"][
                "withheld"
            ]
        )
        self.document["disclosures"] = []
        self.service.policy = ConfiguredPolicy(self.document)
        self.assertTrue(self.service.execute(self.owner, read["action_id"])["result"]["withheld"])
        self.assertTrue(
            self.service.get_execution(self.owner, read["action_id"])["result"]["withheld"]
        )
