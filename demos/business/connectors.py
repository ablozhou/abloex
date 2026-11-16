"""Simulated order service used only by repository demos and their tests."""

import json

from abloex.connectors import Connector, Reconciliation
from abloex.models import NoEffectError, SecurityError, canonical, digest, integer
from abloex.store import Store


DEMO_SCHEMA = """
CREATE TABLE IF NOT EXISTS demo_orders (
 tenant TEXT NOT NULL, project TEXT NOT NULL, resource TEXT NOT NULL,
 balance INTEGER NOT NULL, version INTEGER NOT NULL,
 PRIMARY KEY(tenant,project,resource));
CREATE TABLE IF NOT EXISTS demo_operations (
 operation_id TEXT PRIMARY KEY, digest TEXT NOT NULL, result TEXT NOT NULL);
"""


class DemoOrders:
    def __init__(self, store: Store):
        self.store = store
        with store.transaction() as conn:
            for statement in DEMO_SCHEMA.split(";"):
                if statement.strip():
                    conn.execute(statement)

    def seed(self, tenant: str, project: str, resource: str = "order:1001", balance: int = 10000):
        integer(balance, "balance")
        with self.store.transaction() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO demo_orders VALUES (?,?,?,?,1)",
                (tenant, project, resource, balance),
            )


class ReadOrder(Connector):
    tool_id = "orders.read"

    def __init__(self, orders: DemoOrders):
        self.orders = orders

    def validate(self, arguments):
        if not isinstance(arguments, dict) or arguments:
            raise SecurityError("INVALID_ARGUMENTS")
        return {}

    def execute(self, context, arguments):
        with self.orders.store.connection() as conn:
            row = conn.execute(
                "SELECT balance,version FROM demo_orders WHERE tenant=? AND project=? AND resource=?",
                (context.tenant_id, context.project_id, context.resource),
            ).fetchone()
            if row is None:
                raise NoEffectError("RESOURCE_NOT_FOUND")
            return {"resource": context.resource, **dict(row)}


class RefundOrder(Connector):
    tool_id = "orders.refund"

    def __init__(self, orders: DemoOrders):
        self.orders = orders

    def validate(self, arguments):
        if not isinstance(arguments, dict) or set(arguments) != {"amount"}:
            raise SecurityError("INVALID_ARGUMENTS")
        return {"amount": integer(arguments["amount"], "amount", 1)}

    def cost(self, arguments):
        return arguments["amount"]

    def execute(self, context, arguments):
        request_digest = digest(
            {
                "tenant": context.tenant_id,
                "project": context.project_id,
                "resource": context.resource,
                "version": context.expected_version,
                "arguments": arguments,
            }
        )
        with self.orders.store.transaction() as conn:
            old = conn.execute(
                "SELECT * FROM demo_operations WHERE operation_id=?", (context.operation_id,)
            ).fetchone()
            if old:
                if old["digest"] != request_digest:
                    raise NoEffectError("IDEMPOTENCY_CONFLICT")
                return json.loads(old["result"])
            row = conn.execute(
                "SELECT balance,version FROM demo_orders WHERE tenant=? AND project=? AND resource=?",
                (context.tenant_id, context.project_id, context.resource),
            ).fetchone()
            if row is None:
                raise NoEffectError("RESOURCE_NOT_FOUND")
            if context.expected_version is None or row["version"] != context.expected_version:
                raise NoEffectError("RESOURCE_VERSION_CONFLICT")
            amount = arguments["amount"]
            if row["balance"] < amount:
                raise NoEffectError("INSUFFICIENT_BALANCE")
            result = {
                "resource": context.resource,
                "refunded": amount,
                "balance": row["balance"] - amount,
                "version": row["version"] + 1,
            }
            conn.execute(
                "UPDATE demo_orders SET balance=?,version=? WHERE tenant=? AND project=? AND resource=?",
                (
                    result["balance"],
                    result["version"],
                    context.tenant_id,
                    context.project_id,
                    context.resource,
                ),
            )
            conn.execute(
                "INSERT INTO demo_operations VALUES (?,?,?)",
                (context.operation_id, request_digest, canonical(result)),
            )
            return result

    def reconcile(self, context, arguments):
        expected = digest(
            {
                "tenant": context.tenant_id,
                "project": context.project_id,
                "resource": context.resource,
                "version": context.expected_version,
                "arguments": arguments,
            }
        )
        with self.orders.store.connection() as conn:
            row = conn.execute(
                "SELECT * FROM demo_operations WHERE operation_id=?", (context.operation_id,)
            ).fetchone()
            if row and row["digest"] == expected:
                return Reconciliation("SUCCEEDED", json.loads(row["result"]))
        return None
