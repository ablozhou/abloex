"""Durable at-least-once audit delivery and independently retainable signed checkpoints."""

import hashlib
import json
import time
from uuid import uuid4
from .models import SecurityError, canonical, integer
from .permits import decode


class AuditExporter:
    def __init__(self, store, sink, *, clock=time.time, lease_seconds=60):
        integer(lease_seconds, "lease_seconds", 1, 3600)
        self.store, self.sink, self.clock, self.lease = store, sink, clock, lease_seconds

    def flush(self, limit=100):
        integer(limit, "limit", 1, 1000)
        owner = str(uuid4())
        with self.store.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_outbox WHERE delivered IS NULL AND lease_expires<=? "
                "ORDER BY created,event_id LIMIT ?",
                (self.clock(), limit),
            ).fetchall()
            for row in rows:
                conn.execute(
                    "UPDATE audit_outbox SET lease_owner=?,lease_expires=?,attempts=attempts+1 WHERE event_id=?",
                    (owner, self.clock() + self.lease, row["event_id"]),
                )
        delivered, failed = 0, 0
        for row in rows:
            try:
                # Sink must persist before returning and deduplicate on event_id.
                self.sink(json.loads(row["payload"]))
                with self.store.transaction() as conn:
                    result = conn.execute(
                        "UPDATE audit_outbox SET delivered=?,lease_owner=NULL,lease_expires=0 "
                        "WHERE event_id=? AND lease_owner=? AND delivered IS NULL",
                        (self.clock(), row["event_id"], owner),
                    )
                    delivered += result.rowcount
            except Exception:
                failed += 1
                with self.store.transaction() as conn:
                    conn.execute(
                        "UPDATE audit_outbox SET lease_owner=NULL,lease_expires=0 WHERE event_id=? AND lease_owner=?",
                        (row["event_id"], owner),
                    )
        return {"delivered": delivered, "failed": failed}


def _validate(events):
    previous = ""
    for event in events:
        content = (
            f"{previous}:{event['event_id']}:{event['timestamp']}:{event['task_id']}:"
            f"{canonical(event['principal'])}:{event['kind']}:{canonical(event['metadata'])}"
        )
        calculated = hashlib.sha256(content.encode()).hexdigest()
        if previous != event["prev_hash"] or calculated != event["record_hash"]:
            raise SecurityError("AUDIT_CHAIN_INVALID")
        previous = calculated
    return previous


def create_checkpoint(service, principal, task_id):
    events = service.audit(principal, task_id)
    head = _validate(events)
    claims = {
        "type": "abloex-audit-checkpoint-v1",
        "issuer": service.signer.verifier.issuer,
        "kid": service.signer.verifier.key_id,
        "tenant": principal.tenant_id,
        "task_id": task_id,
        "count": len(events),
        "sequence": events[-1]["sequence"] if events else 0,
        "head_hash": head,
        "created": service.clock(),
    }
    return service.signer.sign(claims)


def verify_checkpoint(service, principal, task_id, token, *, verifier=None):
    """Use the latest checkpoint retained outside the DB trust domain; no expiry or auto-refresh."""
    verifier = verifier or service.signer.verifier
    try:
        if not isinstance(token, str) or len(token) > 8192:
            raise ValueError()
        payload, signature = token.split(".")
        raw = decode(payload)
        verifier.public_key.verify(decode(signature), raw)
        claims = json.loads(raw)
        if (
            claims["type"] != "abloex-audit-checkpoint-v1"
            or claims["kid"] != verifier.key_id
            or claims["issuer"] != verifier.issuer
            or claims["tenant"] != principal.tenant_id
            or claims["task_id"] != task_id
            or canonical(claims).encode() != raw
            or type(claims["count"]) is not int
            or claims["count"] < 0
        ):
            raise ValueError()
    except Exception as exc:
        raise SecurityError("INVALID_AUDIT_CHECKPOINT") from exc
    events = service.audit(principal, task_id)
    _validate(events)
    prefix = events[: claims["count"]]
    if (
        len(prefix) != claims["count"]
        or _validate(prefix) != claims["head_hash"]
        or (prefix[-1]["sequence"] if prefix else 0) != claims["sequence"]
    ):
        raise SecurityError("AUDIT_CHECKPOINT_MISMATCH")
    return {"valid": True, "anchored_count": len(prefix), "current_count": len(events)}
