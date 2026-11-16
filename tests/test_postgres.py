"""Opt-in integration against a disposable schema in ABLOEX_TEST_POSTGRES_DSN."""

from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import tempfile
import unittest
from uuid import uuid4

from abloex import AbloEx, Permission, SecurityError
from abloex.configuration import ConfiguredPolicy
from abloex.permits import PermitSigner
from abloex.policy_registry import PolicyRegistry
from abloex.audit_export import AuditExporter, create_checkpoint, verify_checkpoint
from demos.business.connectors import DemoOrders, ReadOrder, RefundOrder


@unittest.skipUnless(
    os.getenv("ABLOEX_TEST_POSTGRES_DSN"), "Set ABLOEX_TEST_POSTGRES_DSN for real PostgreSQL tests"
)
class PostgresTests(unittest.TestCase):
    def setUp(self):
        from abloex.postgres import PostgresStore

        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.schema = "abloex_test_" + uuid4().hex
        self.store = PostgresStore(os.environ["ABLOEX_TEST_POSTGRES_DSN"], schema=self.schema)
        self.addCleanup(self.drop_schema)
        policy = ConfiguredPolicy.load(
            Path(__file__).resolve().parents[1] / "config/enterprise.toml"
        )
        self.registry = PolicyRegistry(self.store, "local")
        self.registry.publish(policy.document(), expected_revision=0, actor="test-admin")
        self.signer = PermitSigner.load_or_create(Path(self.temp.name) / "key")
        orders = DemoOrders(self.store)
        orders.seed("local", "demo")
        self.service = AbloEx(
            self.store,
            policy,
            self.signer,
            [ReadOrder(orders), RefundOrder(orders)],
            policy_registry=self.registry,
        )
        other_store = PostgresStore(os.environ["ABLOEX_TEST_POSTGRES_DSN"], schema=self.schema)
        other_orders = DemoOrders(other_store)
        self.other = AbloEx(
            other_store,
            policy,
            self.signer,
            [ReadOrder(other_orders), RefundOrder(other_orders)],
            policy_registry=PolicyRegistry(other_store, "local"),
        )
        self.owner = policy.principal("owner")
        self.reviewer = policy.principal("reviewer")

    def drop_schema(self):
        # Only the exact unique schema allocated by this test is removed.
        if not self.schema.startswith("abloex_test_") or len(self.schema) != 44:
            raise RuntimeError("Unexpected test schema")
        with self.store.connection() as conn:
            conn.execute(f'DROP SCHEMA "{self.schema}" CASCADE')

    def test_multi_instance_replay_policy_audit_and_reconciliation(self):
        task = self.service.create_task(
            self.owner, "demo", "pg refund", [Permission("orders.refund", "order:1001")]
        )
        action = self.service.propose(
            self.owner,
            task["task_id"],
            task["grant_id"],
            "orders.refund",
            "order:1001",
            {"amount": 500},
            expected_version=1,
            idempotency_key="refund",
        )
        self.service.decide_approval(
            self.reviewer, action["approval"]["id"], approve=True, expected_version=1
        )
        permit = self.service.prepare(self.owner, action["action_id"])["permit"]

        def dispatch(service):
            try:
                return service.dispatch(self.owner, permit)["status"]
            except SecurityError as exc:
                return exc.code

        with ThreadPoolExecutor(2) as pool:
            self.assertCountEqual(
                list(pool.map(dispatch, [self.service, self.other])), ["SUCCEEDED", "PERMIT_REPLAY"]
            )
        with self.store.connection() as conn:
            self.assertEqual(
                9500, conn.execute("SELECT balance FROM demo_orders").fetchone()["balance"]
            )
        token = create_checkpoint(self.service, self.owner, task["task_id"])
        self.assertTrue(verify_checkpoint(self.other, self.owner, task["task_id"], token)["valid"])
        records = {}
        sink = lambda e: records.update({e["event_id"]: e})
        with ThreadPoolExecutor(2) as pool:
            results = list(
                pool.map(lambda st: AuditExporter(st, sink).flush(), [self.store, self.other.store])
            )
        self.assertEqual(len(records), sum(r["delivered"] for r in results))
        doc = self.service.policy.document()
        doc["users"][0]["enabled"] = False
        self.registry.publish(doc, expected_revision=1, actor="test-admin")
        with self.assertRaises(SecurityError):
            self.other.get_task(self.owner, task["task_id"])

    def test_shared_ancestor_budget_across_instances(self):
        permission = Permission("orders.read", "order:1001")
        task = self.service.create_task(self.owner, "demo", "budget", [permission], max_calls=1)
        actions = [
            self.service.propose(
                self.owner,
                task["task_id"],
                task["grant_id"],
                permission.tool,
                permission.resource,
                {},
                idempotency_key=str(i),
            )
            for i in range(2)
        ]
        permits = [self.service.prepare(self.owner, a["action_id"])["permit"] for a in actions]

        def dispatch(pair):
            service, permit = pair
            try:
                return service.dispatch(self.owner, permit)["status"]
            except SecurityError as exc:
                return exc.code

        with ThreadPoolExecutor(2) as pool:
            self.assertCountEqual(
                list(pool.map(dispatch, zip([self.service, self.other], permits))),
                ["SUCCEEDED", "BUDGET_EXCEEDED"],
            )
