"""Deterministic exact-resource policy, separate from text classifiers."""

from dataclasses import asdict, dataclass
from .models import Decision, Outcome, Permission, Principal, SecurityError, digest, integer


@dataclass(frozen=True)
class Rule:
    tool: str
    resource: str
    roles: tuple[str, ...] = ("operator", "agent")
    approval_required: bool = False
    max_units: int = 0
    required_capabilities: tuple[str, ...] = ()

    def __post_init__(self):
        Permission(self.tool, self.resource)
        integer(self.max_units, "max_units")
        object.__setattr__(self, "roles", tuple(self.roles))
        object.__setattr__(self, "required_capabilities", tuple(self.required_capabilities))


@dataclass(frozen=True)
class Policy:
    rules: tuple[Rule, ...]
    reviewer_role: str = "approver"
    allow_self_approval: bool = False
    max_task_calls: int = 100
    max_task_units: int = 100_000
    max_grant_seconds: int = 3600
    max_delegation_depth: int = 3
    approval_seconds: int = 600
    permit_seconds: int = 60

    def __post_init__(self):
        object.__setattr__(self, "rules", tuple(self.rules))
        keys = [(r.tool, r.resource) for r in self.rules]
        if len(set(keys)) != len(keys):
            raise ValueError("Duplicate policy rule")
        for name in (
            "max_task_calls",
            "max_task_units",
            "max_grant_seconds",
            "max_delegation_depth",
            "approval_seconds",
            "permit_seconds",
        ):
            integer(getattr(self, name), name, 0 if name.endswith(("units", "depth")) else 1)

    @property
    def version(self) -> str:
        return digest(asdict(self))

    def project_access(self, principal, project_id):
        return project_id in principal.project_ids

    def can_create_task(self, principal, project_id):
        return self.project_access(principal, project_id) and "operator" in principal.roles

    def can_delegate(self, principal, project_id):
        return self.project_access(principal, project_id)

    def can_review(self, principal, project_id, groups=()):
        return (
            self.project_access(principal, project_id)
            and principal.agent_id is None
            and self.reviewer_role in principal.roles
        )

    def can_view_task(self, principal, project_id):
        return self.can_review(principal, project_id)

    def resolve_identity(self, key):
        return None

    def allowed(self, principal: Principal, project_id=None) -> frozenset[Permission]:
        return frozenset(
            Permission(r.tool, r.resource)
            for r in self.rules
            if set(r.roles).intersection(principal.roles)
        )

    def evaluate(
        self,
        principal: Principal,
        tool: str,
        resource: str,
        units: int,
        capabilities: frozenset[str],
        *,
        project_id=None,
        arguments=None,
    ) -> Decision:
        integer(units, "connector units")
        rule = next((r for r in self.rules if (r.tool, r.resource) == (tool, resource)), None)
        reason = None
        if rule is None or not set(rule.roles).intersection(principal.roles):
            reason = "POLICY_DENIED"
        elif units > rule.max_units:
            reason = "ACTION_LIMIT_EXCEEDED"
        elif not set(rule.required_capabilities).issubset(capabilities):
            reason = "CAPABILITY_UNAVAILABLE"
        if reason:
            return Decision(Outcome.DENY, reason, self.version)
        return Decision(
            Outcome.REQUIRE_APPROVAL if rule.approval_required else Outcome.ALLOW,
            "HUMAN_REVIEW_REQUIRED" if rule.approval_required else "POLICY_ALLOWED",
            self.version,
        )

    def require(self, principal, tool, resource, units, capabilities, **context) -> Decision:
        decision = self.evaluate(principal, tool, resource, units, capabilities, **context)
        if decision.outcome == Outcome.DENY:
            raise SecurityError(decision.reason)
        return decision
