"""Small, framework-independent domain contracts."""

from dataclasses import asdict, dataclass
from enum import Enum
import hashlib
import json
from typing import Any


class SecurityError(Exception):
    def __init__(self, code: str, message: str | None = None):
        self.code = code
        super().__init__(message or code)


class NoEffectError(Exception):
    """A trusted connector guarantees the rejected operation had no effect."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def canonical(value: Any) -> str:
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
        )
    except (TypeError, ValueError, RecursionError) as exc:
        raise SecurityError("INVALID_JSON") from exc


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def identifier(value: str, name: str = "identifier") -> str:
    if not isinstance(value, str) or not value or len(value) > 256:
        raise SecurityError("INVALID_INPUT", f"Invalid {name}")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise SecurityError("INVALID_INPUT", f"Invalid {name}")
    return value


def integer(value: int, name: str, minimum: int = 0, maximum: int = 10**12) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise SecurityError("INVALID_INPUT", f"Invalid {name}")
    return value


@dataclass(frozen=True)
class Principal:
    tenant_id: str
    subject_id: str
    workload_id: str
    agent_id: str | None = None
    project_ids: tuple[str, ...] = ("default",)
    roles: tuple[str, ...] = ("operator",)

    def __post_init__(self):
        for value in (self.tenant_id, self.subject_id, self.workload_id):
            identifier(value)
        if self.agent_id is not None:
            identifier(self.agent_id)
        object.__setattr__(self, "project_ids", tuple(self.project_ids))
        object.__setattr__(self, "roles", tuple(self.roles))
        for value in (*self.project_ids, *self.roles):
            identifier(value)

    @property
    def key(self) -> str:
        return digest(
            {
                "tenant": self.tenant_id,
                "subject": self.subject_id,
                "workload": self.workload_id,
                "agent": self.agent_id,
            }
        )

    def identity(self) -> dict:
        return {
            "tenant_id": self.tenant_id,
            "subject_id": self.subject_id,
            "workload_id": self.workload_id,
            "agent_id": self.agent_id,
        }


@dataclass(frozen=True, order=True)
class Permission:
    tool: str
    resource: str

    def __post_init__(self):
        identifier(self.tool, "tool")
        identifier(self.resource, "resource")

    def to_dict(self) -> dict:
        return asdict(self)


class Outcome(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


@dataclass(frozen=True)
class Decision:
    outcome: Outcome
    reason: str
    policy_version: str
    matched_policies: tuple[str, ...] = ()
    approval_groups: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "outcome": self.outcome.value,
            "reason": self.reason,
            "policy_version": self.policy_version,
            "matched_policies": list(self.matched_policies),
            "approval_groups": list(self.approval_groups),
        }
