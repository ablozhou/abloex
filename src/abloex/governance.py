"""Governed data paths. Credentials, source loaders and destinations belong to the trusted host."""

import json
from dataclasses import dataclass
from .connectors import Connector, Reconciliation
from .content import ContentContext
from .models import SecurityError, NoEffectError, canonical, digest, identifier


@dataclass(frozen=True)
class Destination:
    send: object
    classifications: frozenset[str] = frozenset({"public"})


class DataExport(Connector):
    tool_id = "data.export"

    def __init__(self, *, policy_provider, loaders, destinations, guard=None):
        self.policy_provider, self.loaders, self.destinations, self.guard = (
            policy_provider,
            dict(loaders),
            dict(destinations),
            guard,
        )

    def validate(self, arguments):
        if not isinstance(arguments, dict) or set(arguments) != {"recipient", "destination"}:
            raise SecurityError("INVALID_ARGUMENTS")
        return {key: identifier(value) for key, value in arguments.items()}

    def execute(self, context, arguments):
        try:
            policy = self.policy_provider()
            if context.policy_version != policy.version:
                raise SecurityError("POLICY_CHANGED")
            fields, classification = policy.disclosure(
                context.principal,
                context.resource,
                arguments["recipient"],
                arguments["destination"],
                context.project_id,
            )
            destination = self.destinations.get(arguments["destination"])
            loader = self.loaders.get((context.tenant_id, context.project_id, context.resource))
            if not destination or not loader or classification not in destination.classifications:
                raise SecurityError("DATA_DISCLOSURE_DENIED")
            data = loader(context)
            # Exact top-level fields. A nested object requires a separately registered resource.
            if not isinstance(data, dict) or any(
                f not in data or isinstance(data[f], (dict, list)) for f in fields
            ):
                raise SecurityError("DATA_FIELDS_INVALID")
            selected = {key: data[key] for key in fields}
            if self.guard:
                selected = json.loads(
                    self.guard.enforce(
                        canonical(selected),
                        ContentContext(
                            "export", classification, arguments["destination"], "application/json"
                        ),
                    )
                )
        except SecurityError as exc:
            raise NoEffectError(exc.code) from exc
        # Trusted transport binds recipient to a verified endpoint/account, receives an idempotency key.
        # It must not accept redirects or arbitrary URLs from the record or recipient alias.
        destination.send(arguments["recipient"], selected, context.operation_id)
        return {"delivered": True, "destination": arguments["destination"], "fields": list(fields)}


class MemoryWrite(Connector):
    tool_id = "memory.write"

    def __init__(self, store):
        self.store = store

    def validate(self, arguments):
        if (
            not isinstance(arguments, dict)
            or set(arguments) != {"content"}
            or not isinstance(arguments["content"], dict)
        ):
            raise SecurityError("INVALID_ARGUMENTS")
        if len(canonical(arguments).encode()) > 65536:
            raise SecurityError("CONTENT_SIZE_LIMIT")
        return json.loads(canonical(arguments))

    def review_arguments(self, arguments):
        return {"content_digest": digest(arguments["content"]), "content_withheld": True}

    def execute(self, context, arguments):
        request_digest = digest(
            {
                "tenant": context.tenant_id,
                "project": context.project_id,
                "resource": context.resource,
                "expected": context.expected_version,
                "args": arguments,
            }
        )
        with self.store.transaction() as conn:
            old = conn.execute(
                "SELECT * FROM memory_operations WHERE operation_id=?", (context.operation_id,)
            ).fetchone()
            if old:
                if old["digest"] != request_digest:
                    raise NoEffectError("IDEMPOTENCY_CONFLICT")
                return json.loads(old["result"])
            row = conn.execute(
                "SELECT version FROM governed_memory WHERE tenant=? AND project=? AND resource=?",
                (context.tenant_id, context.project_id, context.resource),
            ).fetchone()
            version = row["version"] if row else 0
            if (row and context.expected_version != version) or (
                not row and context.expected_version is not None
            ):
                raise NoEffectError("RESOURCE_VERSION_CONFLICT")
            result = {"version": version + 1}
            conn.execute(
                "INSERT INTO governed_memory VALUES (?,?,?,?,?) ON CONFLICT(tenant,project,resource) "
                "DO UPDATE SET content=excluded.content,version=excluded.version",
                (
                    context.tenant_id,
                    context.project_id,
                    context.resource,
                    canonical(arguments["content"]),
                    version + 1,
                ),
            )
            conn.execute(
                "INSERT INTO memory_operations VALUES (?,?,?)",
                (context.operation_id, request_digest, canonical(result)),
            )
            return result

    def reconcile(self, context, arguments):
        expected = digest(
            {
                "tenant": context.tenant_id,
                "project": context.project_id,
                "resource": context.resource,
                "expected": context.expected_version,
                "args": arguments,
            }
        )
        with self.store.connection() as conn:
            row = conn.execute(
                "SELECT * FROM memory_operations WHERE operation_id=?", (context.operation_id,)
            ).fetchone()
            if row and row["digest"] == expected:
                return Reconciliation("SUCCEEDED", json.loads(row["result"]))


class MemoryRead(Connector):
    tool_id = "memory.read"

    def __init__(self, store, *, policy_provider):
        self.store, self.policy_provider = store, policy_provider

    def validate(self, arguments):
        if not isinstance(arguments, dict) or set(arguments) != {"recipient"}:
            raise SecurityError("INVALID_ARGUMENTS")
        return {"recipient": identifier(arguments["recipient"])}

    def view_result(self, principal, project, resource, arguments, result):
        policy = self.policy_provider()
        if policy.principal(arguments["recipient"]).key != principal.key:
            raise SecurityError("DATA_DISCLOSURE_DENIED")
        fields, _ = policy.disclosure(
            principal, resource, arguments["recipient"], "memory.read", project
        )
        if isinstance(result, dict) and isinstance(result.get("content"), dict):
            return {
                **result,
                "content": {
                    key: value for key, value in result["content"].items() if key in fields
                },
            }
        return result

    def execute(self, context, arguments):
        try:
            policy = self.policy_provider()
            if (
                context.policy_version != policy.version
                or policy.principal(arguments["recipient"]).key != context.principal.key
            ):
                raise SecurityError("DATA_DISCLOSURE_DENIED")
            fields, _ = policy.disclosure(
                context.principal,
                context.resource,
                arguments["recipient"],
                "memory.read",
                context.project_id,
            )
        except SecurityError as exc:
            raise NoEffectError(exc.code) from exc
        with self.store.connection() as conn:
            row = conn.execute(
                "SELECT * FROM governed_memory WHERE tenant=? AND project=? AND resource=?",
                (context.tenant_id, context.project_id, context.resource),
            ).fetchone()
        if row is None:
            raise NoEffectError("RESOURCE_NOT_FOUND")
        data = json.loads(row["content"])
        if any(f not in data or isinstance(data[f], (dict, list)) for f in fields):
            raise NoEffectError("DATA_FIELDS_INVALID")
        return {"content": {f: data[f] for f in fields}, "version": row["version"]}
