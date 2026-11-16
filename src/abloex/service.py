"""Authoritative lifecycle. Callers of the SDK must supply trusted principals."""

import hashlib
import json
import logging
import time
from dataclasses import replace
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Callable, Iterable
from uuid import uuid4

from .connectors import Connector, ExecutionContext, Reconciliation
from .content import ContentContext
from .data import safe_result
from .models import (
    NoEffectError,
    Outcome,
    Permission,
    Principal,
    SecurityError,
    canonical,
    digest,
    identifier,
    integer,
)
from .permits import PermitSigner
from .policy import Policy
from .observability import PluginHost, observed
from .security_logger import log_security_event
from .store import Store


def uid() -> str:
    return str(uuid4())


class AbloEx:
    def __init__(
        self,
        store: Store,
        policy: Policy,
        signer: PermitSigner,
        connectors: Iterable[Connector],
        *,
        clock: Callable[[], float] = time.time,
        audience: str = "abloex-executor",
        plugins=(),
        input_guard=None,
        output_guard=None,
        policy_registry=None,
    ):
        self.store, self._policy, self.signer, self.clock = store, policy, signer, clock
        self.policy_registry = policy_registry
        self._policy_context = ContextVar("abloex_policy_snapshot", default=None)
        self._pending_events = ContextVar("abloex_pending_events", default=None)
        self.audience = audience
        self.observers = PluginHost(plugins)
        self.input_guard, self.output_guard = input_guard, output_guard
        for guard in (input_guard, output_guard):
            if guard is not None and guard.observers is None:
                guard.observers = self.observers
        connectors = list(connectors)
        self.connectors = {c.tool_id: c for c in connectors}
        if len(self.connectors) != len(connectors):
            raise ValueError("Duplicate connector")

    @property
    def policy(self):
        current = self._policy_context.get()
        if current is not None:
            return current
        return self.policy_registry.current()[0] if self.policy_registry else self._policy

    @policy.setter
    def policy(self, value):
        if self.policy_registry:
            raise ValueError("Publish through PolicyRegistry; do not replace managed policy")
        self._policy = value

    @contextmanager
    def _transaction(self):
        pending = []
        token = self._pending_events.set(pending)
        try:
            with self.store.transaction() as conn:
                policy = (
                    self.policy_registry.current(conn)[0] if self.policy_registry else self._policy
                )
                snapshot = self._policy_context.set(policy)
                try:
                    yield conn
                finally:
                    self._policy_context.reset(snapshot)
            for event in pending:
                try:
                    log_security_event("AUDIT_EVENT", **event)
                except Exception:
                    self.observers._failed()
        finally:
            self._pending_events.reset(token)

    @contextmanager
    def _connection(self):
        with self.store.connection() as conn:
            policy = self.policy_registry.current(conn)[0] if self.policy_registry else self._policy
            snapshot = self._policy_context.set(policy)
            try:
                yield conn
            finally:
                self._policy_context.reset(snapshot)

    def _classification(self, resource):
        resolver = getattr(self.policy, "resource_classification", None)
        return resolver(resource) if resolver else "internal"

    def _event(self, conn, task_id, principal, kind, **metadata):
        last = conn.execute(
            "SELECT record_hash FROM audit WHERE task_id=? ORDER BY seq DESC LIMIT 1", (task_id,)
        ).fetchone()
        prev_hash = last["record_hash"] if last and last["record_hash"] else ""
        event_id = uid()
        created = self.clock()
        princ_json = canonical(principal.identity())
        meta_json = canonical(metadata)
        record_content = (
            f"{prev_hash}:{event_id}:{created}:{task_id}:{princ_json}:{kind}:{meta_json}"
        )
        record_hash = hashlib.sha256(record_content.encode("utf-8")).hexdigest()
        conn.execute(
            "INSERT INTO audit(event_id,created,task_id,principal,kind,metadata,prev_hash,record_hash) VALUES (?,?,?,?,?,?,?,?)",
            (event_id, created, task_id, princ_json, kind, meta_json, prev_hash, record_hash),
        )
        payload = {
            "event_id": event_id,
            "created": created,
            "task_id": task_id,
            "principal": principal.identity(),
            "kind": kind,
            "metadata": metadata,
            "prev_hash": prev_hash,
            "record_hash": record_hash,
        }
        conn.execute(
            "INSERT INTO audit_outbox(event_id,payload,created) VALUES (?,?,?)",
            (event_id, canonical(payload), created),
        )
        pending = self._pending_events.get()
        if pending is not None:
            pending.append(
                {
                    "task_id": task_id,
                    "principal": principal.key,
                    "kind": kind,
                    "event_id": event_id,
                    "record_hash": record_hash,
                }
            )

    def _lineage(self, conn, grant_id, *, holder=None):
        chain, seen = [], set()
        while grant_id:
            if grant_id in seen or len(seen) > 32:
                raise SecurityError("INVALID_GRANT_CHAIN")
            seen.add(grant_id)
            grant = conn.execute("SELECT * FROM grants WHERE id=?", (grant_id,)).fetchone()
            if grant is None or grant["revoked"] or grant["expires"] <= self.clock():
                raise SecurityError("GRANT_INACTIVE")
            if chain and grant["task_id"] != chain[0]["task_id"]:
                raise SecurityError("INVALID_GRANT_CHAIN")
            chain.append(grant)
            grant_id = grant["parent_id"]
        if not chain or (holder is not None and chain[0]["holder"] != holder):
            raise SecurityError("GRANT_HOLDER_MISMATCH")
        return chain

    def _task(self, conn, principal, task_id, *, owner=False, active=False):
        task = conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        if (
            task is None
            or task["tenant"] != principal.tenant_id
            or not self.policy.project_access(principal, task["project"])
        ):
            raise SecurityError("NOT_FOUND")
        visible = task["owner"] == principal.key
        if not visible and not owner:
            visible = self.policy.can_view_task(principal, task["project"])
            if not visible:
                for grant in conn.execute(
                    "SELECT id FROM grants WHERE task_id=? AND holder=?", (task_id, principal.key)
                ):
                    try:
                        self._lineage(conn, grant["id"], holder=principal.key)
                        visible = True
                        break
                    except SecurityError:
                        continue
        if not visible:
            raise SecurityError("NOT_FOUND")
        if active and task["status"] != "ACTIVE":
            raise SecurityError("TASK_CANCELLED")
        return task

    def _action(self, conn, principal, action_id, *, actor=False, active=False):
        row = conn.execute("SELECT * FROM actions WHERE id=?", (action_id,)).fetchone()
        if row is None:
            raise SecurityError("NOT_FOUND")
        task = self._task(conn, principal, row["task_id"], active=active)
        if actor and row["holder"] != principal.key:
            raise SecurityError("ACTION_ACTOR_MISMATCH")
        spec = json.loads(row["spec"])
        if digest(spec) != row["digest"]:
            raise SecurityError("ACTION_TAMPERED")
        return row, task, spec

    @staticmethod
    def _permissions(grant):
        return frozenset(Permission(**p) for p in json.loads(grant["permissions"]))

    @observed
    def create_task(
        self,
        principal: Principal,
        project_id: str,
        title: str,
        permissions: Iterable[Permission],
        *,
        max_calls=10,
        max_units=1000,
        ttl_seconds=3600,
        delegation_depth=2,
    ) -> dict:
        identifier(project_id, "project")
        if not isinstance(title, str) or not title.strip() or len(title) > 2000:
            raise SecurityError("INVALID_INPUT")
        task_id, grant_id = uid(), uid()
        with self._transaction() as conn:
            if not self.policy.can_create_task(principal, project_id):
                raise SecurityError("POLICY_DENIED")
            permissions = frozenset(permissions)
            if not permissions or not permissions.issubset(
                self.policy.allowed(principal, project_id)
            ):
                raise SecurityError("PRIVILEGE_ESCALATION")
            if any(p.tool not in self.connectors for p in permissions):
                raise SecurityError("UNKNOWN_TOOL")
            integer(max_calls, "max_calls", 1, self.policy.max_task_calls)
            integer(max_units, "max_units", 0, self.policy.max_task_units)
            integer(ttl_seconds, "ttl_seconds", 1, self.policy.max_grant_seconds)
            integer(delegation_depth, "delegation_depth", 0, self.policy.max_delegation_depth)
            conn.execute(
                "INSERT INTO tasks VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    task_id,
                    principal.tenant_id,
                    project_id,
                    principal.key,
                    principal.subject_id,
                    title,
                    "ACTIVE",
                    grant_id,
                    self.clock(),
                ),
            )
            conn.execute(
                "INSERT INTO grants(id,task_id,parent_id,holder,permissions,expires,depth,max_calls,max_units) VALUES (?,?,NULL,?,?,?,?,?,?)",
                (
                    grant_id,
                    task_id,
                    principal.key,
                    canonical([p.to_dict() for p in sorted(permissions)]),
                    self.clock() + ttl_seconds,
                    delegation_depth,
                    max_calls,
                    max_units,
                ),
            )
            self._event(conn, task_id, principal, "TASK_CREATED", grant_id=grant_id)
        return {"task_id": task_id, "grant_id": grant_id, "status": "ACTIVE"}

    @observed
    def delegate(
        self,
        principal: Principal,
        parent_id: str,
        target: Principal,
        permissions: Iterable[Permission],
        *,
        max_calls: int,
        max_units: int,
        ttl_seconds: int = 300,
        delegation_depth: int = 0,
    ) -> dict:
        permissions = frozenset(permissions)
        with self._transaction() as conn:
            parent = self._lineage(conn, parent_id, holder=principal.key)[0]
            task = self._task(conn, principal, parent["task_id"], active=True)
            if not self.policy.can_delegate(principal, task["project"]):
                raise SecurityError("POLICY_DENIED")
            if target.tenant_id != task["tenant"] or not self.policy.project_access(
                target, task["project"]
            ):
                raise SecurityError("INVALID_DELEGATE")
            if not permissions or not permissions.issubset(self._permissions(parent)):
                raise SecurityError("PRIVILEGE_ESCALATION")
            if not permissions.issubset(
                self.policy.allowed(principal, task["project"])
            ) or not permissions.issubset(self.policy.allowed(target, task["project"])):
                raise SecurityError("POLICY_DENIED")
            integer(max_calls, "max_calls", 1, parent["max_calls"])
            integer(max_units, "max_units", 0, parent["max_units"])
            integer(delegation_depth, "delegation_depth", 0, parent["depth"] - 1)
            integer(ttl_seconds, "ttl_seconds", 1, self.policy.max_grant_seconds)
            expires = self.clock() + ttl_seconds
            if expires > parent["expires"]:
                raise SecurityError("DELEGATION_EXPIRY_ESCALATION")
            grant_id = uid()
            conn.execute(
                "INSERT INTO grants(id,task_id,parent_id,holder,permissions,expires,depth,max_calls,max_units) VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    grant_id,
                    task["id"],
                    parent_id,
                    target.key,
                    canonical([p.to_dict() for p in sorted(permissions)]),
                    expires,
                    delegation_depth,
                    max_calls,
                    max_units,
                ),
            )
            self._event(
                conn,
                task["id"],
                principal,
                "GRANT_DELEGATED",
                grant_id=grant_id,
                parent_grant_id=parent_id,
                target=target.identity(),
            )
        return {"grant_id": grant_id, "task_id": task["id"], "expires_at": expires}

    def _current(self, conn, principal, row, spec):
        chain = self._lineage(conn, row["grant_id"], holder=principal.key)
        permission = Permission(spec["tool"], spec["resource"])
        if any(permission not in self._permissions(g) for g in chain):
            raise SecurityError("PRIVILEGE_ESCALATION")
        connector = self.connectors.get(spec["tool"])
        if connector is None or connector.version != spec["tool_version"]:
            raise SecurityError("TOOL_VERSION_CHANGED")
        validated = connector.validate(spec["arguments"])
        if canonical(validated) != canonical(spec["arguments"]):
            raise SecurityError("ACTION_TAMPERED")
        units = integer(connector.cost(validated), "connector units")
        context = {"project_id": spec["project_id"], "arguments": validated}
        decision = self.policy.require(
            principal, spec["tool"], spec["resource"], units, connector.capabilities, **context
        )
        # A configured directory rechecks every grant holder's current authority.
        # Historical delegation never preserves removed roles or disabled accounts.
        if self.policy.resolve_identity(principal.key) is not None:
            decisions = [decision]
            for grant in chain[1:]:
                ancestor = self.policy.resolve_identity(grant["holder"])
                if ancestor is None:
                    raise SecurityError("GRANT_AUTHORITY_INACTIVE")
                decisions.append(
                    self.policy.require(
                        ancestor,
                        spec["tool"],
                        spec["resource"],
                        units,
                        connector.capabilities,
                        **context,
                    )
                )
            approval = any(d.outcome == Outcome.REQUIRE_APPROVAL for d in decisions)
            decision = replace(
                decision,
                outcome=Outcome.REQUIRE_APPROVAL if approval else Outcome.ALLOW,
                reason="HUMAN_REVIEW_REQUIRED" if approval else "POLICY_ALLOWED",
                matched_policies=tuple(sorted({p for d in decisions for p in d.matched_policies})),
                approval_groups=tuple(sorted({g for d in decisions for g in d.approval_groups})),
            )
        guard_version = self.input_guard.version if self.input_guard else None
        if spec.get("input_guard_version") != guard_version:
            raise SecurityError("CONTENT_POLICY_CHANGED")
        if self.input_guard:
            original = canonical(validated)
            checked = self.input_guard.enforce(
                original,
                ContentContext(
                    "tool_input",
                    self._classification(spec["resource"]),
                    media_type="application/json",
                ),
            )
            if checked != original:
                raise SecurityError("CONTENT_TRANSFORMATION_REQUIRED")
        return connector, units, decision, chain

    def _new_approval(self, conn, principal, row, decision):
        if row["approval_id"]:
            old = conn.execute(
                "SELECT * FROM approvals WHERE id=?", (row["approval_id"],)
            ).fetchone()
            if old["policy_version"] == decision.policy_version and old["expires"] > self.clock():
                if old["status"] == "REJECTED":
                    raise SecurityError("APPROVAL_REJECTED")
                return dict(old)
        approval_id = uid()
        conn.execute(
            "INSERT INTO approvals(id,action_id,digest,policy_version,status,expires) VALUES (?,?,?,?,?,?)",
            (
                approval_id,
                row["id"],
                row["digest"],
                decision.policy_version,
                "PENDING",
                self.clock() + self.policy.approval_seconds,
            ),
        )
        conn.execute(
            "UPDATE actions SET approval_id=?,status='AWAITING_APPROVAL' WHERE id=?",
            (approval_id, row["id"]),
        )
        self._event(
            conn,
            row["task_id"],
            principal,
            "APPROVAL_REQUESTED",
            action_id=row["id"],
            approval_id=approval_id,
            action_digest=row["digest"],
            policy_version=decision.policy_version,
        )
        return dict(conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone())

    @observed
    def propose(
        self,
        principal: Principal,
        task_id: str,
        grant_id: str,
        tool: str,
        resource: str,
        arguments: dict,
        *,
        idempotency_key: str,
        expected_version: int | None = None,
    ) -> dict:
        identifier(idempotency_key, "idempotency_key")
        Permission(tool, resource)
        if expected_version is not None:
            integer(expected_version, "expected_version", 1)
        if len(canonical(arguments)) > 65536:
            raise SecurityError("ARGUMENTS_TOO_LARGE")
        with self._transaction() as conn:
            task = self._task(conn, principal, task_id, active=True)
            chain = self._lineage(conn, grant_id, holder=principal.key)
            if chain[0]["task_id"] != task_id:
                raise SecurityError("GRANT_TASK_MISMATCH")
            connector = self.connectors.get(tool)
            if connector is None:
                raise SecurityError("UNKNOWN_TOOL")
            validated = connector.validate(arguments)
            spec = {
                "schema_version": 1,
                "task_id": task_id,
                "grant_id": grant_id,
                "principal": principal.identity(),
                "project_id": task["project"],
                "tool": tool,
                "tool_version": connector.version,
                "resource": resource,
                "arguments": validated,
                "expected_version": expected_version,
                "idempotency_key": idempotency_key,
            }
            if self.input_guard:
                spec["input_guard_version"] = self.input_guard.version
            existing = conn.execute(
                "SELECT * FROM actions WHERE task_id=? AND holder=? AND idem_key=?",
                (task_id, principal.key, idempotency_key),
            ).fetchone()
            if existing:
                old = json.loads(existing["spec"])
                old.pop("action_id")
                if canonical(old) != canonical(spec):
                    raise SecurityError("IDEMPOTENCY_CONFLICT")
                return self._action_view(conn, existing)
            action_id = uid()
            spec["action_id"] = action_id
            synthetic = {"grant_id": grant_id}
            _, _, decision, _ = self._current(conn, principal, synthetic, spec)
            conn.execute(
                "INSERT INTO actions(id,task_id,grant_id,holder,idem_key,spec,digest,status,created) VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    action_id,
                    task_id,
                    grant_id,
                    principal.key,
                    idempotency_key,
                    canonical(spec),
                    digest(spec),
                    "READY",
                    self.clock(),
                ),
            )
            row = conn.execute("SELECT * FROM actions WHERE id=?", (action_id,)).fetchone()
            self._event(
                conn,
                task_id,
                principal,
                "ACTION_PROPOSED",
                action_id=action_id,
                grant_id=grant_id,
                action_digest=row["digest"],
                decision=decision.to_dict(),
            )
            if decision.outcome == Outcome.REQUIRE_APPROVAL:
                self._new_approval(conn, principal, row, decision)
            return self._action_view(
                conn, conn.execute("SELECT * FROM actions WHERE id=?", (action_id,)).fetchone()
            )

    def _action_view(self, conn, row):
        approval = conn.execute(
            "SELECT * FROM approvals WHERE id=?", (row["approval_id"],)
        ).fetchone()
        spec = json.loads(row["spec"])
        connector = self.connectors.get(spec["tool"])
        if connector is None:
            spec["arguments"] = {"withheld": True}
        else:
            spec["arguments"] = connector.review_arguments(spec["arguments"])
        return {
            "action_id": row["id"],
            "task_id": row["task_id"],
            "status": row["status"],
            "digest": row["digest"],
            "spec": spec,
            "approval": dict(approval) if approval else None,
        }

    @observed
    def get_action(self, principal, action_id):
        with self._connection() as conn:
            row, _, _ = self._action(conn, principal, action_id)
            return self._action_view(conn, row)

    @observed
    def request_approval(self, principal, action_id):
        with self._transaction() as conn:
            row, _, spec = self._action(conn, principal, action_id, actor=True, active=True)
            execution = conn.execute(
                "SELECT status FROM executions WHERE action_id=?", (action_id,)
            ).fetchone()
            if execution and execution["status"] != "PREPARED":
                raise SecurityError("ALREADY_DISPATCHED")
            _, _, decision, _ = self._current(conn, principal, row, spec)
            if decision.outcome != Outcome.REQUIRE_APPROVAL:
                return {"required": False}
            return self._new_approval(conn, principal, row, decision)

    @observed
    def decide_approval(self, principal, approval_id, *, approve: bool, expected_version: int):
        if type(approve) is not bool:
            raise SecurityError("INVALID_INPUT")
        integer(expected_version, "expected_version", 1)
        with self._transaction() as conn:
            approval = conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
            if approval is None:
                raise SecurityError("NOT_FOUND")
            row, task, spec = self._action(conn, principal, approval["action_id"], active=True)
            if not self.policy.can_review(principal, task["project"]):
                raise SecurityError("REVIEWER_REQUIRED")
            if not self.policy.allow_self_approval and principal.subject_id in (
                task["owner_subject"],
                spec["principal"]["subject_id"],
            ):
                raise SecurityError("SELF_APPROVAL_DENIED")
            if (
                row["approval_id"] != approval_id
                or approval["status"] != "PENDING"
                or approval["version"] != expected_version
            ):
                raise SecurityError("APPROVAL_CONFLICT")
            if (
                approval["expires"] <= self.clock()
                or approval["policy_version"] != self.policy.version
                or approval["digest"] != row["digest"]
            ):
                raise SecurityError("APPROVAL_STALE")
            actor = self.policy.resolve_identity(row["holder"])
            if actor is not None:
                _, _, decision, _ = self._current(conn, actor, row, spec)
                if not self.policy.can_review(principal, task["project"], decision.approval_groups):
                    raise SecurityError("REVIEWER_REQUIRED")
            self._lineage(conn, row["grant_id"])
            status = "APPROVED" if approve else "REJECTED"
            conn.execute(
                "UPDATE approvals SET status=?,reviewer=?,version=version+1 WHERE id=?",
                (status, principal.key, approval_id),
            )
            conn.execute("UPDATE actions SET status=? WHERE id=?", (status, row["id"]))
            self._event(
                conn,
                task["id"],
                principal,
                status,
                action_id=row["id"],
                approval_id=approval_id,
                action_digest=row["digest"],
                policy_version=self.policy.version,
            )
            return dict(
                conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
            )

    def _check_approval(self, conn, row, decision):
        if decision.outcome != Outcome.REQUIRE_APPROVAL:
            return
        approval = conn.execute(
            "SELECT * FROM approvals WHERE id=?", (row["approval_id"],)
        ).fetchone()
        if approval is None or approval["status"] != "APPROVED":
            raise SecurityError("APPROVAL_REQUIRED")
        if (
            approval["expires"] <= self.clock()
            or approval["policy_version"] != decision.policy_version
            or approval["digest"] != row["digest"]
        ):
            raise SecurityError("APPROVAL_STALE")

    @observed
    def prepare(self, principal, action_id) -> dict:
        with self._transaction() as conn:
            row, _, spec = self._action(conn, principal, action_id, actor=True, active=True)
            _, _, decision, _ = self._current(conn, principal, row, spec)
            self._check_approval(conn, row, decision)
            old = conn.execute(
                "SELECT * FROM executions WHERE action_id=?", (action_id,)
            ).fetchone()
            if old and old["status"] != "PREPARED":
                return {"execution": self._execution_view(old, principal, conn), "permit": None}
            if old:
                claims = json.loads(old["claims"])
                if (
                    claims["expires_at"] > self.clock()
                    and claims["policy_version"] == self.policy.version
                ):
                    return {
                        "execution": self._execution_view(old, principal, conn),
                        "permit": self.signer.sign(claims),
                    }
            execution_id = old["id"] if old else uid()
            claims = {
                "type": "abloex-execution-v1",
                "issuer": self.signer.verifier.issuer,
                "kid": self.signer.verifier.key_id,
                "audience": self.audience,
                "permit_id": uid(),
                "execution_id": execution_id,
                "action_id": action_id,
                "action_digest": row["digest"],
                "holder": principal.key,
                "policy_version": self.policy.version,
                "issued_at": self.clock(),
                "expires_at": self.clock() + self.policy.permit_seconds,
            }
            if old:
                conn.execute(
                    "UPDATE executions SET permit_id=?,claims=?,updated=? WHERE id=?",
                    (claims["permit_id"], canonical(claims), self.clock(), execution_id),
                )
            else:
                conn.execute(
                    "INSERT INTO executions(id,action_id,permit_id,claims,status,created,updated) VALUES (?,?,?,?,?,?,?)",
                    (
                        execution_id,
                        action_id,
                        claims["permit_id"],
                        canonical(claims),
                        "PREPARED",
                        self.clock(),
                        self.clock(),
                    ),
                )
            self._event(
                conn,
                row["task_id"],
                principal,
                "EXECUTION_PREPARED",
                action_id=action_id,
                execution_id=execution_id,
                permit_id=claims["permit_id"],
            )
            execution = conn.execute(
                "SELECT * FROM executions WHERE id=?", (execution_id,)
            ).fetchone()
            return {
                "execution": self._execution_view(execution, principal, conn),
                "permit": self.signer.sign(claims),
            }

    def _execution_view(self, row, principal, conn):
        action = conn.execute("SELECT spec FROM actions WHERE id=?", (row["action_id"],)).fetchone()
        spec = json.loads(action["spec"])
        result = json.loads(row["result"]) if row["result"] else None
        connector = self.connectors.get(spec["tool"])
        if result is not None:
            if connector is None or connector.version != spec["tool_version"]:
                result = {"withheld": True, "reason": "TOOL_VERSION_CHANGED"}
            else:
                try:
                    result = connector.view_result(
                        principal, spec["project_id"], spec["resource"], spec["arguments"], result
                    )
                except SecurityError as exc:
                    # A changed read permission must not roll back a completed effect's receipt.
                    result = {"withheld": True, "reason": exc.code}
                except Exception:
                    # Read projection failures cannot erase the durable completion receipt.
                    result = {"withheld": True, "reason": "RESULT_VIEW_UNAVAILABLE"}
        return {
            "execution_id": row["id"],
            "action_id": row["action_id"],
            "status": row["status"],
            "result": result,
        }

    @observed
    def dispatch(self, principal, permit: str) -> dict:
        claims = self.signer.verifier.verify(permit, audience=self.audience, now=self.clock())
        with self._transaction() as conn:
            # Waiting for the database writer must not extend the permit's validity.
            if not claims["issued_at"] <= self.clock() < claims["expires_at"]:
                raise SecurityError("INVALID_PERMIT")
            row, task, spec = self._action(
                conn, principal, claims["action_id"], actor=True, active=True
            )
            execution = conn.execute(
                "SELECT * FROM executions WHERE id=?", (claims["execution_id"],)
            ).fetchone()
            if (
                execution is None
                or execution["action_id"] != row["id"]
                or execution["claims"] != canonical(claims)
            ):
                raise SecurityError("INVALID_PERMIT")
            if execution["status"] != "PREPARED":
                log_security_event(
                    "PERMIT_REPLAY_ATTEMPT",
                    level=logging.WARNING,
                    execution_id=claims.get("execution_id"),
                    holder=principal.key,
                )
                raise SecurityError("PERMIT_REPLAY")
            if claims["holder"] != principal.key or claims["action_digest"] != row["digest"]:
                raise SecurityError("INVALID_PERMIT")
            if claims["policy_version"] != self.policy.version:
                raise SecurityError("POLICY_CHANGED")
            connector, units, decision, chain = self._current(conn, principal, row, spec)
            classification = self._classification(spec["resource"])
            self._check_approval(conn, row, decision)
            for grant in chain:
                if (
                    grant["used_calls"] + 1 > grant["max_calls"]
                    or grant["used_units"] + units > grant["max_units"]
                ):
                    raise SecurityError("BUDGET_EXCEEDED")
            for grant in chain:
                conn.execute(
                    "UPDATE grants SET used_calls=used_calls+1,used_units=used_units+? WHERE id=?",
                    (units, grant["id"]),
                )
            conn.execute(
                "UPDATE executions SET status='DISPATCHED',updated=? WHERE id=?",
                (self.clock(), execution["id"]),
            )
            self._event(
                conn,
                task["id"],
                principal,
                "EXECUTION_DISPATCHED",
                action_id=row["id"],
                execution_id=execution["id"],
                grant_id=row["grant_id"],
                units=units,
            )
        context = ExecutionContext(
            task["tenant"],
            task["project"],
            task["id"],
            row["id"],
            execution["id"],
            spec["resource"],
            spec["expected_version"],
            principal,
            claims["policy_version"],
            classification,
        )
        try:
            raw_result = connector.execute(context, spec["arguments"])
            if self.output_guard:
                try:
                    result = safe_result(
                        json.loads(
                            self.output_guard.enforce(
                                canonical(raw_result),
                                ContentContext(
                                    "tool_output",
                                    context.classification,
                                    media_type="application/json",
                                ),
                            )
                        )
                    )
                except SecurityError as exc:
                    # The effect has already succeeded. Withhold content, never retry it.
                    result = {"withheld": True, "reason": exc.code}
            else:
                result = safe_result(raw_result)
            status = "SUCCEEDED"
        except NoEffectError as exc:
            result, status = safe_result({"reason": exc.code}), "FAILED"
        except Exception:
            # An arbitrary exception may follow an external side effect. Never retry it here.
            result, status = (
                {"reason": "OUTCOME_UNKNOWN", "requires_reconciliation": True},
                "UNKNOWN",
            )
        with self._transaction() as conn:
            latest = conn.execute(
                "SELECT * FROM executions WHERE id=?", (execution["id"],)
            ).fetchone()
            if latest["status"] in {"SUCCEEDED", "FAILED"}:
                return self._execution_view(latest, principal, conn)
            conn.execute(
                "UPDATE executions SET status=?,result=?,updated=? WHERE id=?",
                (status, canonical(result), self.clock(), execution["id"]),
            )
            conn.execute("UPDATE actions SET status=? WHERE id=?", (status, row["id"]))
            self._event(
                conn,
                task["id"],
                principal,
                "EXECUTION_FINISHED",
                action_id=row["id"],
                execution_id=execution["id"],
                status=status,
            )
            return self._execution_view(
                conn.execute("SELECT * FROM executions WHERE id=?", (execution["id"],)).fetchone(),
                principal,
                conn,
            )

    @observed
    def execute(self, principal, action_id):
        # Retrieving an already dispatched result does not confer fresh execution rights.
        with self._connection() as conn:
            row, _, _ = self._action(conn, principal, action_id, actor=True)
            existing = conn.execute(
                "SELECT * FROM executions WHERE action_id=?", (action_id,)
            ).fetchone()
            if existing and existing["status"] != "PREPARED":
                return self._execution_view(existing, principal, conn)
        prepared = self.prepare(principal, action_id)
        if prepared["permit"] is None:
            return prepared["execution"]
        try:
            return self.dispatch(principal, prepared["permit"])
        except SecurityError as exc:
            if exc.code != "PERMIT_REPLAY":
                raise
            return self.get_execution(principal, action_id)

    @observed
    def reconcile_execution(self, principal, action_id, *, lease_seconds=60):
        integer(lease_seconds, "lease_seconds", 1, 3600)
        owner = uid()
        with self._transaction() as conn:
            row, task, spec = self._action(conn, principal, action_id)
            self._task(conn, principal, task["id"], owner=True)
            execution = conn.execute(
                "SELECT * FROM executions WHERE action_id=?", (action_id,)
            ).fetchone()
            if execution is None:
                raise SecurityError("NOT_FOUND")
            if execution["status"] not in {"UNKNOWN", "DISPATCHED"}:
                return self._execution_view(execution, principal, conn)
            if execution["lease_expires"] > self.clock():
                raise SecurityError("RECONCILIATION_BUSY")
            classification = self._classification(spec["resource"])
            connector = self.connectors.get(spec["tool"])
            if connector is None or connector.version != spec["tool_version"]:
                raise SecurityError("TOOL_VERSION_CHANGED")
            conn.execute(
                "UPDATE executions SET lease_owner=?,lease_expires=? WHERE id=?",
                (owner, self.clock() + lease_seconds, execution["id"]),
            )
        context = ExecutionContext(
            task["tenant"],
            task["project"],
            task["id"],
            action_id,
            execution["id"],
            spec["resource"],
            spec["expected_version"],
            principal,
            json.loads(execution["claims"])["policy_version"],
            classification,
        )
        try:
            evidence = connector.reconcile(context, spec["arguments"])
            if isinstance(evidence, Reconciliation):
                result = safe_result(evidence.result)
                if self.output_guard:
                    try:
                        result = safe_result(
                            json.loads(
                                self.output_guard.enforce(
                                    canonical(evidence.result),
                                    ContentContext(
                                        "tool_output",
                                        context.classification,
                                        media_type="application/json",
                                    ),
                                )
                            )
                        )
                    except SecurityError as exc:
                        result = {"withheld": True, "reason": exc.code}
            else:
                evidence = None
        except Exception:
            evidence = None
        with self._transaction() as conn:
            current = conn.execute(
                "SELECT * FROM executions WHERE id=?", (execution["id"],)
            ).fetchone()
            if current["lease_owner"] != owner or current["status"] not in {
                "UNKNOWN",
                "DISPATCHED",
            }:
                return self._execution_view(current, principal, conn)
            if evidence:
                conn.execute(
                    "UPDATE executions SET status=?,result=?,updated=?,lease_owner=NULL,lease_expires=0 WHERE id=?",
                    (evidence.status, canonical(result), self.clock(), execution["id"]),
                )
                conn.execute("UPDATE actions SET status=? WHERE id=?", (evidence.status, action_id))
            else:
                conn.execute(
                    "UPDATE executions SET lease_owner=NULL,lease_expires=0 WHERE id=?",
                    (execution["id"],),
                )
            self._event(
                conn,
                task["id"],
                principal,
                "EXECUTION_RECONCILED",
                action_id=action_id,
                status=evidence.status if evidence else "UNKNOWN",
            )
            return self._execution_view(
                conn.execute("SELECT * FROM executions WHERE id=?", (execution["id"],)).fetchone(),
                principal,
                conn,
            )

    @observed
    def get_execution(self, principal, action_id):
        with self._connection() as conn:
            self._action(conn, principal, action_id)
            row = conn.execute(
                "SELECT * FROM executions WHERE action_id=?", (action_id,)
            ).fetchone()
            if row is None:
                raise SecurityError("NOT_FOUND")
            return self._execution_view(row, principal, conn)

    @observed
    def get_task(self, principal, task_id):
        with self._connection() as conn:
            task = self._task(conn, principal, task_id)
            return {
                "task_id": task["id"],
                "project_id": task["project"],
                "status": task["status"],
                "title": task["title"],
                "grant_id": task["root_grant"],
            }

    @observed
    def cancel_task(self, principal, task_id):
        with self._transaction() as conn:
            self._task(conn, principal, task_id, owner=True)
            conn.execute("UPDATE tasks SET status='CANCELLED' WHERE id=?", (task_id,))
            self._event(conn, task_id, principal, "TASK_CANCELLED")
        return {"task_id": task_id, "status": "CANCELLED", "in_flight_effects_may_complete": True}

    @observed
    def revoke_grant(self, principal, grant_id):
        with self._transaction() as conn:
            grant = conn.execute("SELECT * FROM grants WHERE id=?", (grant_id,)).fetchone()
            if grant is None:
                raise SecurityError("NOT_FOUND")
            task = self._task(conn, principal, grant["task_id"])
            parent = conn.execute(
                "SELECT holder FROM grants WHERE id=?", (grant["parent_id"],)
            ).fetchone()
            if task["owner"] != principal.key and (
                parent is None or parent["holder"] != principal.key
            ):
                raise SecurityError("REVOCATION_DENIED")
            conn.execute("UPDATE grants SET revoked=1 WHERE id=?", (grant_id,))
            self._event(conn, task["id"], principal, "GRANT_REVOKED", grant_id=grant_id)
        return {"grant_id": grant_id, "revoked": True}

    @observed
    def audit(self, principal, task_id):
        with self._connection() as conn:
            self._task(conn, principal, task_id)
            return [
                {
                    "sequence": r["seq"],
                    "event_id": r["event_id"],
                    "timestamp": r["created"],
                    "task_id": r["task_id"],
                    "principal": json.loads(r["principal"]),
                    "kind": r["kind"],
                    "metadata": json.loads(r["metadata"]),
                    "prev_hash": r["prev_hash"],
                    "record_hash": r["record_hash"],
                }
                for r in conn.execute(
                    "SELECT * FROM audit WHERE task_id=? ORDER BY seq", (task_id,)
                )
            ]

    @observed
    def verify_audit(self, principal, task_id) -> dict:
        """Verify the cryptographic hash chain integrity of audit records for a task."""
        with self._connection() as conn:
            self._task(conn, principal, task_id)
            rows = conn.execute(
                "SELECT * FROM audit WHERE task_id=? ORDER BY seq", (task_id,)
            ).fetchall()
            expected_prev = ""
            for r in rows:
                if r["prev_hash"] != expected_prev:
                    log_security_event(
                        "AUDIT_CHAIN_INTEGRITY_COMPROMISED",
                        level=logging.CRITICAL,
                        task_id=task_id,
                        broken_sequence=r["seq"],
                        reason="PREV_HASH_MISMATCH",
                    )
                    return {
                        "valid": False,
                        "broken_sequence": r["seq"],
                        "reason": "PREV_HASH_MISMATCH",
                    }
                content = f"{expected_prev}:{r['event_id']}:{r['created']}:{r['task_id']}:{r['principal']}:{r['kind']}:{r['metadata']}"
                expected_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
                if r["record_hash"] != expected_hash:
                    log_security_event(
                        "AUDIT_CHAIN_INTEGRITY_COMPROMISED",
                        level=logging.CRITICAL,
                        task_id=task_id,
                        broken_sequence=r["seq"],
                        reason="RECORD_HASH_MISMATCH",
                    )
                    return {
                        "valid": False,
                        "broken_sequence": r["seq"],
                        "reason": "RECORD_HASH_MISMATCH",
                    }
                expected_prev = expected_hash
            return {"valid": True, "count": len(rows), "head_hash": expected_prev}
