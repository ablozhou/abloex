"""No-network, no-LLM multi-agent example using a simulated business connector."""

from pathlib import Path
from uuid import uuid4

from .connectors import DemoOrders, ReadOrder, RefundOrder
from abloex.models import Permission, Principal, SecurityError
from abloex.permits import PermitSigner
from abloex.policy import Policy, Rule
from abloex.service import AbloEx
from abloex.store import Store
from abloex.configuration import ConfiguredPolicy, ConfigurationError


def create_demo_service(state_dir, *, project="demo", policy_path=None):
    configured = ConfiguredPolicy.load(policy_path) if policy_path else None
    people = None
    if configured:
        people = {
            name: configured.principal(name) for name in ("owner", "reader", "executor", "reviewer")
        }
        # These restrictions describe the mock connector, not the framework directory.
        if any(p.tenant_id != "local" for p in people.values()) or project != "demo":
            raise ConfigurationError("The business demo requires tenant local and project demo")
    state_dir = Path(state_dir)
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    store = Store(state_dir / "state.sqlite")
    signer = PermitSigner.load_or_create(state_dir / "signing.key")
    orders = DemoOrders(store)
    orders.seed("local", project)
    policy = configured or Policy(
        (
            Rule("orders.read", "order:1001"),
            Rule("orders.refund", "order:1001", approval_required=True, max_units=1000),
        )
    )
    service = AbloEx(store, policy, signer, [ReadOrder(orders), RefundOrder(orders)])
    people = people or {
        "owner": Principal("local", "alice", "cli", project_ids=(project,), roles=("operator",)),
        "reader": Principal("local", "alice", "agent-worker", "reader", (project,), ("agent",)),
        "executor": Principal("local", "alice", "agent-worker", "executor", (project,), ("agent",)),
        "reviewer": Principal(
            "local", "bob", "review-console", project_ids=(project,), roles=("approver",)
        ),
    }
    return service, people


def run_demo(state_dir, *, human_review=None, policy_path=None):
    # Separate project resources make repeated demo runs independent.
    project = "demo" if policy_path else "demo-" + uuid4().hex[:12]
    service, people = create_demo_service(state_dir, project=project, policy_path=policy_path)
    owner, reader, executor, reviewer = (
        people[k] for k in ("owner", "reader", "executor", "reviewer")
    )
    permissions = [
        Permission("orders.read", "order:1001"),
        Permission("orders.refund", "order:1001"),
    ]
    task = service.create_task(
        owner,
        project,
        "Inspect and approve a simulated refund",
        permissions,
        max_calls=4,
        max_units=500,
    )
    read_grant = service.delegate(
        owner, task["grant_id"], reader, permissions[:1], max_calls=2, max_units=0
    )
    exec_grant = service.delegate(
        owner, task["grant_id"], executor, permissions[1:], max_calls=1, max_units=500
    )
    read = service.propose(
        reader,
        task["task_id"],
        read_grant["grant_id"],
        "orders.read",
        "order:1001",
        {},
        idempotency_key="inspect",
    )
    order = service.execute(reader, read["action_id"])
    change = service.propose(
        executor,
        task["task_id"],
        exec_grant["grant_id"],
        "orders.refund",
        "order:1001",
        {"amount": 500},
        expected_version=order["result"]["version"],
        idempotency_key="refund",
    )
    try:
        service.execute(executor, change["action_id"])
        raise RuntimeError("Demo invariant failed: execution before approval")
    except SecurityError as exc:
        blocked_reason = exc.code
        if blocked_reason != "APPROVAL_REQUIRED":
            raise
    # Default is explicitly simulated human approval, never approval of a real service.
    approved = True if human_review is None else human_review(change)
    service.decide_approval(
        reviewer, change["approval"]["id"], approve=approved, expected_version=1
    )
    if approved:
        result = service.execute(executor, change["action_id"])
        retried = service.execute(executor, change["action_id"])
        if result != retried:
            raise RuntimeError("Demo invariant failed: idempotency")
    else:
        result = {"status": "REJECTED"}
    events = service.audit(owner, task["task_id"])
    return {
        "mode": "simulated-business-service",
        "approval_mode": "simulated" if human_review is None else "interactive",
        "task": task,
        "blocked_before_approval": blocked_reason,
        "read_result": order,
        "refund_result": result,
        "audit_events": len(events),
        "state_directory": str(Path(state_dir).resolve()),
    }
