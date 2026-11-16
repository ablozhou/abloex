"""Trusted-admin policy publication. Readers load the active snapshot in admission transactions."""

import json
import time
from uuid import uuid4

from .configuration import ConfiguredPolicy
from .models import SecurityError, canonical, identifier, integer


class PolicyRegistry:
    def __init__(self, store, tenant_id, *, clock=time.time):
        self.store, self.tenant_id, self.clock = store, identifier(tenant_id), clock

    def publish(self, document, *, expected_revision, actor):
        """Admin SDK only. Authenticate administrators before calling; never expose to agents."""
        integer(expected_revision, "expected_revision")
        identifier(actor, "administrative actor")
        policy = ConfiguredPolicy(document)
        if policy.tenant_id != self.tenant_id:
            raise SecurityError("POLICY_TENANT_MISMATCH")
        with self.store.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM policy_active WHERE tenant=?", (self.tenant_id,)
            ).fetchone()
            revision = row["revision"] if row else 0
            if revision != expected_revision:
                raise SecurityError("POLICY_REVISION_CONFLICT")
            conn.execute(
                "INSERT INTO policy_snapshots(tenant,version,document) VALUES (?,?,?) ON CONFLICT(tenant,version) DO NOTHING",
                (self.tenant_id, policy.version, canonical(policy.document())),
            )
            revision += 1
            conn.execute(
                "INSERT INTO policy_active(tenant,version,revision) VALUES (?,?,?) "
                "ON CONFLICT(tenant) DO UPDATE SET version=excluded.version,revision=excluded.revision",
                (self.tenant_id, policy.version, revision),
            )
            event_id = str(uuid4())
            conn.execute(
                "INSERT INTO policy_changes VALUES (?,?,?,?,?,?,?)",
                (
                    event_id,
                    self.tenant_id,
                    revision,
                    row["version"] if row else None,
                    policy.version,
                    actor,
                    self.clock(),
                ),
            )
            payload = {
                "event_id": event_id,
                "kind": "POLICY_PUBLISHED",
                "tenant": self.tenant_id,
                "revision": revision,
                "policy_version": policy.version,
                "actor": actor,
            }
            conn.execute(
                "INSERT INTO audit_outbox(event_id,payload,created) VALUES (?,?,?)",
                (event_id, canonical(payload), self.clock()),
            )
        return {"revision": revision, "policy_version": policy.version}

    def current(self, conn=None):
        if conn is None:
            with self.store.connection() as connection:
                return self.current(connection)
        row = conn.execute(
            "SELECT s.document,a.version,a.revision FROM policy_active a "
            "JOIN policy_snapshots s ON s.tenant=a.tenant AND s.version=a.version WHERE a.tenant=?",
            (self.tenant_id,),
        ).fetchone()
        if row is None:
            raise SecurityError("POLICY_UNAVAILABLE")
        policy = ConfiguredPolicy(json.loads(row["document"]))
        if policy.version != row["version"]:
            raise SecurityError("POLICY_SNAPSHOT_TAMPERED")
        return policy, row["revision"]
