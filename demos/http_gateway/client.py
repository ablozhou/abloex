"""Run the simulated refund lifecycle against the local development gateway."""

import json
import os
import sys
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def run_flow(request):
    """request(role, method, path, body) returns (HTTP status, decoded JSON)."""

    def call(role, method, path, body=None, expected=200):
        status, value = request(role, method, path, body)
        if status != expected:
            raise RuntimeError(f"{method} {path}: expected {expected}, received {status}: {value}")
        return value

    permissions = [
        {"tool": "orders.read", "resource": "order:1001"},
        {"tool": "orders.refund", "resource": "order:1001"},
    ]
    task = call(
        "owner",
        "POST",
        "/v1/tasks",
        {
            "project_id": "demo",
            "title": "HTTP simulated refund",
            "permissions": permissions,
            "max_calls": 2,
            "max_units": 100,
        },
        expected=201,
    )
    task_path = f"/v1/tasks/{task['task_id']}"
    read = call(
        "owner",
        "POST",
        task_path + "/actions",
        {
            "grant_id": task["grant_id"],
            **permissions[0],
            "arguments": {},
            "idempotency_key": "read",
        },
        expected=201,
    )
    order = call("owner", "POST", f"/v1/actions/{read['action_id']}/execute")
    grant = call(
        "owner",
        "POST",
        f"/v1/grants/{task['grant_id']}/delegations",
        {"target": "executor", "permissions": permissions[1:], "max_calls": 1, "max_units": 100},
        expected=201,
    )
    action = call(
        "agent",
        "POST",
        task_path + "/actions",
        {
            "grant_id": grant["grant_id"],
            **permissions[1],
            "arguments": {"amount": 100},
            "expected_version": order["result"]["version"],
            "idempotency_key": "refund",
        },
        expected=201,
    )
    execute_path = f"/v1/actions/{action['action_id']}/execute"
    blocked = call("agent", "POST", execute_path, expected=403)
    if blocked != {"error": "APPROVAL_REQUIRED"}:
        raise RuntimeError("Expected approval gating")
    # Simulated business only: this script deliberately acts as the human reviewer.
    call(
        "reviewer",
        "POST",
        f"/v1/approvals/{action['approval']['id']}/decision",
        {"approve": True, "expected_version": action["approval"]["version"]},
    )
    executed = call("agent", "POST", execute_path)
    repeated = call("agent", "POST", execute_path)
    if executed != repeated or executed["status"] != "SUCCEEDED":
        raise RuntimeError("Execution or idempotency check failed")
    events = call("owner", "GET", task_path + "/events")
    return {
        "task_id": task["task_id"],
        "approval_mode": "simulated",
        "blocked": blocked["error"],
        "execution": executed,
        "idempotency_verified": True,
        "audit_events": len(events),
    }


def main():
    from .gateway import GatewayConfigurationError, load_tokens

    try:
        tokens = load_tokens(os.environ)
    except GatewayConfigurationError as exc:
        print(f"Client configuration error: {exc}", file=sys.stderr)
        return 2

    def request(role, method, path, body):
        token = tokens[f"ABLOEX_{role.upper()}_TOKEN"]
        req = Request(
            "http://127.0.0.1:8080" + path,
            method=method,
            headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
            data=json.dumps(body).encode() if body is not None else None,
        )
        try:
            response = urlopen(req, timeout=30)
        except HTTPError as exc:
            response = exc
        with response:
            return response.status, json.load(response)

    print(json.dumps(run_flow(request), indent=2))


if __name__ == "__main__":
    raise SystemExit(main())
