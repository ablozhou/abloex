from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from dataclasses import replace
import multiprocessing
from pathlib import Path
import tempfile
import unittest

from abloex import AbloEx, Permission, Policy, Principal, Rule, SecurityError
from demos.business.connectors import DemoOrders, ReadOrder, RefundOrder
from abloex.data import safe_result
from demos.business.app import run_demo
from abloex.models import NoEffectError, canonical
from abloex.permits import PermitSigner
from abloex.store import Store


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


def dispatch_in_process(payload):
    path, policy, principal, token, now = payload
    store = Store(Path(path) / "state.sqlite")
    service = AbloEx(
        store,
        policy,
        PermitSigner.load_or_create(Path(path) / "signing.key"),
        [ReadOrder(DemoOrders(store)), RefundOrder(DemoOrders(store))],
        clock=lambda: now,
    )
    try:
        return service.dispatch(principal, token)["status"]
    except SecurityError as exc:
        return exc.code


class CoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        self.clock = Clock()
        self.store = Store(self.path / "state.sqlite")
        self.signer = PermitSigner.load_or_create(self.path / "signing.key")
        self.policy = Policy(
            (
                Rule("orders.read", "order:1001"),
                Rule("orders.refund", "order:1001", approval_required=True, max_units=1000),
            )
        )
        self.orders = DemoOrders(self.store)
        self.orders.seed("tenant-a", "project-a")
        self.owner = Principal("tenant-a", "alice", "console", project_ids=("project-a",))
        self.agent = Principal(
            "tenant-a", "alice", "worker", "executor", ("project-a",), ("agent",)
        )
        self.reviewer = Principal(
            "tenant-a", "bob", "review", project_ids=("project-a",), roles=("approver",)
        )
        self.permissions = [
            Permission("orders.read", "order:1001"),
            Permission("orders.refund", "order:1001"),
        ]
        self.service = self.reopen()

    def reopen(self):
        store = Store(self.path / "state.sqlite")
        return AbloEx(
            store,
            self.policy,
            PermitSigner.load_or_create(self.path / "signing.key"),
            [ReadOrder(DemoOrders(store)), RefundOrder(DemoOrders(store))],
            clock=self.clock,
        )

    def assertDenied(self, code, fn, *args, **kwargs):
        with self.assertRaises(SecurityError) as raised:
            fn(*args, **kwargs)
        self.assertEqual(code, raised.exception.code)

    def task(self, **kwargs):
        return self.service.create_task(
            self.owner, "project-a", "Test task", self.permissions, **kwargs
        )

    def change(self, task=None, *, actor=None, grant=None, key="refund", amount=100, version=1):
        task = task or self.task()
        actor = actor or self.owner
        return self.service.propose(
            actor,
            task["task_id"],
            grant or task["grant_id"],
            "orders.refund",
            "order:1001",
            {"amount": amount},
            expected_version=version,
            idempotency_key=key,
        )

    def approve(self, action):
        return self.service.decide_approval(
            self.reviewer,
            action["approval"]["id"],
            approve=True,
            expected_version=action["approval"]["version"],
        )

    def read(self, task, *, actor=None, grant=None, key="read"):
        return self.service.propose(
            actor or self.owner,
            task["task_id"],
            grant or task["grant_id"],
            "orders.read",
            "order:1001",
            {},
            idempotency_key=key,
        )

    def test_full_demo(self):
        result = run_demo(self.path / "demo")
        self.assertEqual("APPROVAL_REQUIRED", result["blocked_before_approval"])
        self.assertEqual("SUCCEEDED", result["refund_result"]["status"])
        self.assertGreaterEqual(result["audit_events"], 10)

    def test_approval_required_and_idempotent_business_effect(self):
        action = self.change()
        self.assertDenied(
            "APPROVAL_REQUIRED", self.service.execute, self.owner, action["action_id"]
        )
        self.approve(action)
        first = self.service.execute(self.owner, action["action_id"])
        second = self.reopen().execute(self.owner, action["action_id"])
        self.assertEqual(first, second)
        self.assertEqual(9900, first["result"]["balance"])
        with self.store.connection() as conn:
            self.assertEqual(1, conn.execute("SELECT COUNT(*) FROM demo_operations").fetchone()[0])

    def test_scope_resource_and_root_escalation(self):
        self.assertDenied(
            "PRIVILEGE_ESCALATION",
            self.service.create_task,
            self.owner,
            "project-a",
            "bad",
            [Permission("orders.refund", "order:other")],
        )
        task = self.task()
        grant = self.service.delegate(
            self.owner, task["grant_id"], self.agent, self.permissions[:1], max_calls=2, max_units=0
        )
        self.assertDenied(
            "PRIVILEGE_ESCALATION", self.change, task, actor=self.agent, grant=grant["grant_id"]
        )
        self.assertDenied(
            "UNKNOWN_TOOL",
            self.service.propose,
            self.owner,
            task["task_id"],
            task["grant_id"],
            "shell.exec",
            "order:1001",
            {},
            idempotency_key="bad",
        )

    def test_tenant_project_and_same_tenant_object_isolation(self):
        task = self.task()
        action = self.change(task)
        outsiders = [
            replace(self.owner, tenant_id="tenant-b"),
            replace(self.owner, project_ids=("other",)),
            replace(self.owner, subject_id="mallory"),
        ]
        for principal in outsiders:
            for call, arg in (
                (self.service.get_task, task["task_id"]),
                (self.service.audit, task["task_id"]),
                (self.service.get_action, action["action_id"]),
                (self.service.execute, action["action_id"]),
            ):
                self.assertDenied("NOT_FOUND", call, principal, arg)

    def test_holder_and_workload_binding(self):
        task = self.task()
        grant = self.service.delegate(
            self.owner, task["grant_id"], self.agent, self.permissions, max_calls=2, max_units=100
        )
        self.assertDenied("GRANT_HOLDER_MISMATCH", self.change, task, grant=grant["grant_id"])
        impostor = replace(self.agent, workload_id="other-worker")
        self.assertDenied("NOT_FOUND", self.service.get_task, impostor, task["task_id"])
        action = self.change(task, actor=self.agent, grant=grant["grant_id"])
        self.assertDenied(
            "ACTION_ACTOR_MISMATCH", self.service.execute, self.owner, action["action_id"]
        )

    def test_depth_expiry_and_budget_attenuation(self):
        task = self.task(max_calls=2, max_units=100, delegation_depth=1)
        for kwargs in (
            {"max_calls": 3, "max_units": 100},
            {"max_calls": 1, "max_units": 101},
            {"max_calls": 1, "max_units": 10, "delegation_depth": 1},
        ):
            self.assertDenied(
                "INVALID_INPUT",
                self.service.delegate,
                self.owner,
                task["grant_id"],
                self.agent,
                self.permissions,
                **kwargs,
            )
        self.clock.now += 3500
        self.assertDenied(
            "DELEGATION_EXPIRY_ESCALATION",
            self.service.delegate,
            self.owner,
            task["grant_id"],
            self.agent,
            self.permissions,
            max_calls=1,
            max_units=100,
            ttl_seconds=300,
        )

    def test_same_key_different_arguments_conflicts(self):
        task = self.task()
        action = self.change(task)
        self.assertEqual(action, self.change(task))
        self.assertDenied("IDEMPOTENCY_CONFLICT", self.change, task, amount=101)
        self.assertDenied("IDEMPOTENCY_CONFLICT", self.change, task, version=2)

    def test_argument_validation_rejects_boolean_and_extra_fields(self):
        for amount in (True, 0, -1, 1.5, "100"):
            self.assertDenied("INVALID_INPUT", self.change, amount=amount)
        task = self.task()
        self.assertDenied(
            "INVALID_ARGUMENTS",
            self.service.propose,
            self.owner,
            task["task_id"],
            task["grant_id"],
            "orders.refund",
            "order:1001",
            {"amount": 1, "tenant_id": "other"},
            idempotency_key="extra",
        )

    def test_self_approval_and_agent_approval_denied(self):
        action = self.change()
        self.assertDenied(
            "REVIEWER_REQUIRED",
            self.service.decide_approval,
            self.owner,
            action["approval"]["id"],
            approve=True,
            expected_version=1,
        )
        self.assertDenied(
            "SELF_APPROVAL_DENIED",
            self.service.decide_approval,
            replace(self.owner, roles=("operator", "approver")),
            action["approval"]["id"],
            approve=True,
            expected_version=1,
        )
        self.assertDenied(
            "NOT_FOUND",
            self.service.decide_approval,
            replace(self.agent, roles=("approver",)),
            action["approval"]["id"],
            approve=True,
            expected_version=1,
        )

    def test_concurrent_approval_one_winner(self):
        action = self.change()

        def approve():
            try:
                return self.approve(action)["status"]
            except SecurityError as exc:
                return exc.code

        with ThreadPoolExecutor(2) as pool:
            outcomes = list(pool.map(lambda _: approve(), range(2)))
        self.assertCountEqual(["APPROVED", "APPROVAL_CONFLICT"], outcomes)

    def test_policy_change_invalidates_approval_then_reapproval(self):
        action = self.change()
        self.approve(action)
        self.service.policy = replace(self.policy, max_task_units=99999)
        self.assertDenied("APPROVAL_STALE", self.service.execute, self.owner, action["action_id"])
        approval = self.service.request_approval(self.owner, action["action_id"])
        self.assertNotEqual(action["approval"]["id"], approval["id"])
        self.service.decide_approval(
            self.reviewer, approval["id"], approve=True, expected_version=1
        )
        self.assertEqual(
            "SUCCEEDED", self.service.execute(self.owner, action["action_id"])["status"]
        )

    def test_expired_approval(self):
        action = self.change()
        self.approve(action)
        self.clock.now += self.policy.approval_seconds + 1
        self.assertDenied("APPROVAL_STALE", self.service.execute, self.owner, action["action_id"])

    def test_restart_waiting_for_approval_does_not_need_old_token(self):
        action = self.change()
        self.clock.now += 120
        restarted = self.reopen()
        restarted.decide_approval(
            self.reviewer, action["approval"]["id"], approve=True, expected_version=1
        )
        self.assertEqual("SUCCEEDED", restarted.execute(self.owner, action["action_id"])["status"])

    def test_permit_tamper_audience_and_expiry(self):
        task = self.task()
        action = self.read(task)
        prepared = self.service.prepare(self.owner, action["action_id"])
        token = prepared["permit"]
        self.assertDenied("INVALID_PERMIT", self.service.dispatch, self.owner, "X" + token[1:])
        self.assertDenied(
            "INVALID_PERMIT", self.signer.verifier.verify, token, audience="other", now=self.clock()
        )
        self.clock.now += 61
        self.assertDenied("INVALID_PERMIT", self.service.dispatch, self.owner, token)
        # A new permit can replace an unused expired one.
        self.assertEqual(
            "SUCCEEDED", self.service.execute(self.owner, action["action_id"])["status"]
        )

    def test_permit_replay_survives_restart(self):
        action = self.read(self.task())
        token = self.service.prepare(self.owner, action["action_id"])["permit"]
        self.service.dispatch(self.owner, token)
        self.assertDenied("PERMIT_REPLAY", self.reopen().dispatch, self.owner, token)

    def test_concurrent_permit_consumption(self):
        action = self.read(self.task())
        token = self.service.prepare(self.owner, action["action_id"])["permit"]

        def dispatch(_):
            try:
                return self.reopen().dispatch(self.owner, token)["status"]
            except SecurityError as exc:
                return exc.code

        with ThreadPoolExecutor(4) as pool:
            outcomes = list(pool.map(dispatch, range(4)))
        self.assertEqual(1, outcomes.count("SUCCEEDED"))
        self.assertEqual(3, outcomes.count("PERMIT_REPLAY"))

    def test_separate_processes_cannot_replay_permit(self):
        action = self.read(self.task())
        token = self.service.prepare(self.owner, action["action_id"])["permit"]
        payload = (str(self.path), self.policy, self.owner, token, self.clock())
        with ProcessPoolExecutor(2, mp_context=multiprocessing.get_context("spawn")) as pool:
            outcomes = list(pool.map(dispatch_in_process, [payload, payload]))
        self.assertCountEqual(["SUCCEEDED", "PERMIT_REPLAY"], outcomes)

    def test_sibling_agents_share_root_budget_concurrently(self):
        task = self.task(max_calls=1, max_units=0)
        actors = [replace(self.agent, agent_id="agent-" + str(i)) for i in range(2)]
        actions = []
        for actor in actors:
            grant = self.service.delegate(
                self.owner, task["grant_id"], actor, self.permissions[:1], max_calls=1, max_units=0
            )
            actions.append(self.read(task, actor=actor, grant=grant["grant_id"]))

        def execute(pair):
            actor, action = pair
            try:
                return self.service.execute(actor, action["action_id"])["status"]
            except SecurityError as exc:
                return exc.code

        with ThreadPoolExecutor(2) as pool:
            outcomes = list(pool.map(execute, zip(actors, actions)))
        self.assertCountEqual(["SUCCEEDED", "BUDGET_EXCEEDED"], outcomes)

    def test_cancel_after_prepare_blocks_dispatch(self):
        task = self.task()
        action = self.read(task)
        token = self.service.prepare(self.owner, action["action_id"])["permit"]
        self.service.cancel_task(self.owner, task["task_id"])
        self.assertDenied("TASK_CANCELLED", self.service.dispatch, self.owner, token)

    def test_policy_changes_after_prepare_block_old_permit(self):
        action = self.read(self.task())
        token = self.service.prepare(self.owner, action["action_id"])["permit"]
        self.service.policy = replace(self.policy, max_task_units=9999)
        self.assertDenied("POLICY_CHANGED", self.service.dispatch, self.owner, token)

    def test_grant_expiry_after_prepare_blocks_dispatch(self):
        task = self.task(ttl_seconds=10)
        action = self.read(task)
        token = self.service.prepare(self.owner, action["action_id"])["permit"]
        self.clock.now += 11
        self.assertDenied("GRANT_INACTIVE", self.service.dispatch, self.owner, token)

    def test_tool_upgrade_invalidates_approved_action(self):
        action = self.change()
        self.approve(action)
        upgraded = RefundOrder(self.orders)
        upgraded.version = "2"
        self.service.connectors["orders.refund"] = upgraded
        self.assertDenied(
            "TOOL_VERSION_CHANGED", self.service.execute, self.owner, action["action_id"]
        )

    def test_shared_business_unit_budget(self):
        class MeteredRead(ReadOrder):
            def cost(inner, arguments):
                return 100

        self.service.connectors["orders.read"] = MeteredRead(self.orders)
        self.service.policy = Policy((Rule("orders.read", "order:1001", max_units=100),))
        task = self.service.create_task(
            self.owner, "project-a", "metered", self.permissions[:1], max_calls=10, max_units=100
        )
        actors = [replace(self.agent, agent_id="metered-" + str(i)) for i in range(2)]
        actions = []
        for actor in actors:
            grant = self.service.delegate(
                self.owner,
                task["grant_id"],
                actor,
                self.permissions[:1],
                max_calls=2,
                max_units=100,
            )
            actions.append(self.read(task, actor=actor, grant=grant["grant_id"]))

        def execute(pair):
            actor, action = pair
            try:
                return self.service.execute(actor, action["action_id"])["status"]
            except SecurityError as exc:
                return exc.code

        with ThreadPoolExecutor(2) as pool:
            outcomes = list(pool.map(execute, zip(actors, actions)))
        self.assertCountEqual(["SUCCEEDED", "BUDGET_EXCEEDED"], outcomes)

    def test_grant_from_another_task_is_rejected(self):
        first, second = self.task(), self.task()
        self.assertDenied("GRANT_TASK_MISMATCH", self.read, first, grant=second["grant_id"])

    def test_same_resource_id_is_partitioned_by_tenant(self):
        other = replace(self.owner, tenant_id="tenant-b")
        self.orders.seed("tenant-b", "project-a", balance=1234)
        task = self.service.create_task(
            other, "project-a", "other", self.permissions[:1], max_units=0
        )
        action = self.read(task, actor=other)
        self.assertEqual(
            1234, self.service.execute(other, action["action_id"])["result"]["balance"]
        )
        own = self.read(self.task())
        self.assertEqual(
            10000, self.service.execute(self.owner, own["action_id"])["result"]["balance"]
        )

    def test_current_actor_roles_rechecked_at_dispatch(self):
        action = self.read(self.task())
        token = self.service.prepare(self.owner, action["action_id"])["permit"]
        self.assertDenied(
            "POLICY_DENIED", self.service.dispatch, replace(self.owner, roles=()), token
        )

    def test_revoked_parent_invalidates_child(self):
        task = self.task()
        grant = self.service.delegate(
            self.owner, task["grant_id"], self.agent, self.permissions[:1], max_calls=1, max_units=0
        )
        action = self.read(task, actor=self.agent, grant=grant["grant_id"])
        self.service.revoke_grant(self.owner, task["grant_id"])
        self.assertDenied("NOT_FOUND", self.service.execute, self.agent, action["action_id"])

    def test_resource_version_conflict_has_no_effect(self):
        task = self.task()
        one = self.change(task, key="one")
        two = self.change(task, key="two")
        self.approve(one)
        self.approve(two)
        self.service.execute(self.owner, one["action_id"])
        result = self.service.execute(self.owner, two["action_id"])
        self.assertEqual("FAILED", result["status"])
        self.assertEqual("RESOURCE_VERSION_CONFLICT", result["result"]["reason"])

    def test_action_substitution_detected(self):
        action = self.change()
        self.approve(action)
        with self.store.transaction() as conn:
            spec = action["spec"]
            spec["arguments"]["amount"] = 999
            conn.execute(
                "UPDATE actions SET spec=? WHERE id=?", (canonical(spec), action["action_id"])
            )
        self.assertDenied("ACTION_TAMPERED", self.service.execute, self.owner, action["action_id"])

    def test_unknown_outcome_never_retried(self):
        class Uncertain(ReadOrder):
            count = 0

            def execute(inner, context, arguments):
                inner.count += 1
                raise TimeoutError("could have completed externally")

        connector = Uncertain(self.orders)
        self.service.connectors["orders.read"] = connector
        action = self.read(self.task())
        first = self.service.execute(self.owner, action["action_id"])
        self.assertEqual("UNKNOWN", first["status"])
        self.assertEqual(first, self.service.execute(self.owner, action["action_id"]))
        self.assertEqual(1, connector.count)

    def test_crash_left_dispatched_is_not_replayed(self):
        class Crashed(ReadOrder):
            def execute(inner, context, arguments):
                raise KeyboardInterrupt()

        self.service.connectors["orders.read"] = Crashed(self.orders)
        action = self.read(self.task())
        with self.assertRaises(KeyboardInterrupt):
            self.service.execute(self.owner, action["action_id"])
        self.assertEqual(
            "DISPATCHED", self.reopen().execute(self.owner, action["action_id"])["status"]
        )

    def test_audit_failure_rolls_back_admission(self):
        task = self.task()
        action = self.read(task)
        token = self.service.prepare(self.owner, action["action_id"])["permit"]
        with self.store.transaction() as conn:
            conn.execute(
                "CREATE TRIGGER audit_failure BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'audit unavailable'); END"
            )
        with self.assertRaises(Exception):
            self.service.dispatch(self.owner, token)
        self.assertEqual(
            "PREPARED", self.service.get_execution(self.owner, action["action_id"])["status"]
        )
        with self.store.connection() as conn:
            self.assertEqual(
                0,
                conn.execute(
                    "SELECT used_calls FROM grants WHERE id=?", (task["grant_id"],)
                ).fetchone()[0],
            )

    def test_secret_redaction_and_audit_metadata(self):
        secret = "sk-" + "a" * 30
        result = safe_result({"key": secret, "nested": ["Bearer abc.def.ghi"]})
        self.assertNotIn(secret, canonical(result))
        self.assertNotIn("abc.def.ghi", canonical(result))
        action = self.change()
        events = canonical(self.service.audit(self.owner, action["task_id"]))
        self.assertNotIn('"arguments"', events)
        self.assertNotIn('"permit"', events)

    def test_connector_failure_details_are_redacted(self):
        secret = "sk-" + "z" * 30

        class FailedRead(ReadOrder):
            def execute(inner, context, arguments):
                raise NoEffectError(secret)

        self.service.connectors["orders.read"] = FailedRead(self.orders)
        action = self.read(self.task())
        result = self.service.execute(self.owner, action["action_id"])
        self.assertEqual("FAILED", result["status"])
        self.assertNotIn(secret, canonical(result))

    def test_rejected_approval_does_not_execute(self):
        action = self.change()
        self.service.decide_approval(
            self.reviewer, action["approval"]["id"], approve=False, expected_version=1
        )
        self.assertDenied(
            "APPROVAL_REQUIRED", self.service.execute, self.owner, action["action_id"]
        )

    def test_missing_capability_fails_closed(self):
        self.service.policy = Policy(
            (Rule("orders.read", "order:1001", required_capabilities=("network_isolation",)),)
        )
        task = self.service.create_task(self.owner, "project-a", "capability", self.permissions[:1])
        self.assertDenied("CAPABILITY_UNAVAILABLE", self.read, task)

    def test_extended_redaction_patterns(self):
        google_key = "AIzaSy" + "A" * 33
        gh_token = "ghp_" + "B" * 36
        jwt_token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        db_url = "postgres://admin:super_secret_pw@db.internal:5432/mydb"
        payload = {
            "gkey": google_key,
            "ghtoken": gh_token,
            "jwt": jwt_token,
            "conn": db_url,
            "user_password": "plain_password_123",
            "api_key": "some_custom_key",
            "auth_token": "bearer-opaque-token",
        }
        redacted = safe_result(payload)
        canon = canonical(redacted)
        self.assertNotIn(google_key, canon)
        self.assertNotIn(gh_token, canon)
        self.assertNotIn(jwt_token, canon)
        self.assertNotIn("super_secret_pw", canon)
        self.assertNotIn("plain_password_123", canon)
        self.assertNotIn("some_custom_key", canon)
        self.assertNotIn("bearer-opaque-token", canon)

    def test_audit_chain_hashing_and_tamper_detection(self):
        task = self.task()
        self.change(task)
        verification = self.service.verify_audit(self.owner, task["task_id"])
        self.assertTrue(verification["valid"])
        self.assertGreater(verification["count"], 0)
        self.assertTrue(len(verification["head_hash"]) > 0)

        # Tampering with an audit record breaks the chain
        with self.store.transaction() as conn:
            conn.execute(
                "UPDATE audit SET kind='TAMPERED' WHERE task_id=? AND seq=(SELECT MIN(seq) FROM audit WHERE task_id=?)",
                (task["task_id"], task["task_id"]),
            )

        tampered_check = self.service.verify_audit(self.owner, task["task_id"])
        self.assertFalse(tampered_check["valid"])


if __name__ == "__main__":
    unittest.main()
