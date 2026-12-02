"""Versioned, trusted JSON authorization snapshots. No request-supplied roles or attributes."""

from datetime import datetime, timezone
import json
from pathlib import Path
import time
from typing import Annotated, Callable, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
    model_validator,
)

from .models import (
    Decision,
    Outcome,
    Permission,
    Principal,
    SecurityError,
    canonical,
    digest,
    integer,
)
from .policy import Policy
from .rule_engines import RuleEngineRegistry, RuleEvaluationContext, default_rule_engines

Name = Annotated[
    str, StringConstraints(min_length=1, max_length=256, pattern=r"^[^\x00-\x1f\x7f]+$")
]
Count = Annotated[int, Field(ge=0, le=10**12)]
Positive = Annotated[int, Field(ge=1, le=10**12)]
Scalar = str | int | bool


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class Entity(Model):
    id: Name


class Project(Entity):
    domain_id: Name


class User(Entity):
    kind: Literal["human", "service"] = "human"
    enabled: bool = True
    attributes: dict[Name, Scalar] = Field(default_factory=dict)


class Group(Entity):
    members: list[Name]


class Capability(Model):
    tool: Name
    resource: Name


class Workload(Entity):
    kind: Literal["human", "agent", "service"]
    actions: list[Name]
    permissions: list[Capability] = Field(default_factory=list)
    attributes: dict[Name, Scalar] = Field(default_factory=dict)


class Identity(Entity):
    user_id: Name
    workload_id: Name
    agent_id: Name | None = None
    attributes: dict[Name, Scalar] = Field(default_factory=dict)


class Role(Entity):
    actions: list[Name]


class Scope(Model):
    kind: Literal["tenant", "domain", "project"]
    id: Name


class Subject(Model):
    kind: Literal["user", "group"]
    id: Name


class Binding(Entity):
    subject: Subject
    role_id: Name
    scope: Scope


class Resource(Entity):
    project_id: Name
    type: Name
    attributes: dict[Name, Scalar] = Field(default_factory=dict)


class AccessRule(Entity):
    effect: Literal["allow", "deny"]
    actions: list[Name] = Field(min_length=1)
    scope: Scope
    roles: list[Name] = Field(default_factory=list)
    resource_ids: list[Name] = Field(default_factory=list)
    resource_type: Name | None = None
    principal_attributes: dict[Name, Scalar] = Field(default_factory=dict)
    resource_attributes: dict[Name, Scalar] = Field(default_factory=dict)
    argument_equals: dict[Name, Scalar] = Field(default_factory=dict)
    condition: str | None = Field(default=None, max_length=4096)
    condition_engine: Literal["cel", "cedar", "rego", "opa"] | None = None
    max_units: Count = 0
    required_capabilities: list[Name] = Field(default_factory=list)
    approval_required: bool = False
    approval_group: Name | None = None

    @model_validator(mode="after")
    def approval_consistency(self):
        if set(self.actions).intersection(
            {"tasks.create", "tasks.delegate", "tasks.read", "tasks.review"}
        ):
            raise ValueError(
                "Resource policies accept connector actions, not framework control actions"
            )
        if self.condition_engine and not self.condition:
            raise ValueError("condition_engine requires condition")
        if self.approval_group and not self.approval_required:
            raise ValueError("approval_group requires approval_required")
        if self.effect == "deny" and (
            self.approval_required or self.required_capabilities or self.max_units
        ):
            raise ValueError("deny rules cannot carry execution obligations")
        return self


class DisclosureRule(Entity):
    resource_id: Name
    sender_id: Name
    recipient_id: Name
    destination: Name
    fields: list[Name] = Field(min_length=1)


class Limits(Model):
    allow_self_approval: bool = False
    max_task_calls: Positive = 100
    max_task_units: Count = 100_000
    max_grant_seconds: Positive = 3600
    max_delegation_depth: Annotated[int, Field(ge=0, le=32)] = 3
    approval_seconds: Positive = 600
    permit_seconds: Positive = 60


class Configuration(Model):
    schema_version: Literal[1]
    tenant_id: Name
    domains: list[Entity]
    projects: list[Project]
    users: list[User]
    groups: list[Group] = Field(default_factory=list)
    workloads: list[Workload]
    identities: list[Identity]
    roles: list[Role]
    bindings: list[Binding]
    resources: list[Resource]
    policies: list[AccessRule]
    disclosures: list[DisclosureRule] = Field(default_factory=list)
    limits: Limits = Field(default_factory=Limits)
    rule_engine: Literal["native", "cel", "cedar", "rego", "opa"] = "native"
    rule_policies: dict[str, str] = Field(default_factory=dict)
    environment_attributes: dict[Name, Scalar] = Field(default_factory=dict)

    @field_validator("schema_version", mode="before")
    @classmethod
    def strict_version(cls, value):
        if type(value) is not int:
            raise ValueError("schema_version must be integer 1")
        return value

    @model_validator(mode="after")
    def references(self):
        names = (
            "domains",
            "projects",
            "users",
            "groups",
            "workloads",
            "identities",
            "roles",
            "bindings",
            "resources",
            "policies",
            "disclosures",
        )
        indexes = {}
        for name in names:
            values = getattr(self, name)
            indexes[name] = {v.id: v for v in values}
            if len(indexes[name]) != len(values):
                raise ValueError(f"Duplicate ID in {name}")

        def ref(table, key):
            if key not in indexes[table]:
                raise ValueError(f"Unknown {table} reference: {key}")
            return indexes[table][key]

        def scope(value):
            if value.kind == "tenant":
                if value.id != self.tenant_id:
                    raise ValueError("Scope belongs to another tenant")
            else:
                ref(value.kind + "s", value.id)

        for project in self.projects:
            ref("domains", project.domain_id)
        for group in self.groups:
            for member in group.members:
                ref("users", member)
        fingerprints = set()
        for identity in self.identities:
            user = ref("users", identity.user_id)
            workload = ref("workloads", identity.workload_id)
            if (workload.kind == "agent") != (identity.agent_id is not None):
                raise ValueError("Only agent workloads must have agent_id")
            if workload.kind == "human" and user.kind != "human":
                raise ValueError("Human workload requires a human user")
            key = (identity.user_id, identity.workload_id, identity.agent_id)
            if key in fingerprints:
                raise ValueError("Duplicate identity fingerprint")
            fingerprints.add(key)
        for binding in self.bindings:
            ref(binding.subject.kind + "s", binding.subject.id)
            ref("roles", binding.role_id)
            scope(binding.scope)
        for resource in self.resources:
            ref("projects", resource.project_id)
        for workload in self.workloads:
            for permission in workload.permissions:
                ref("resources", permission.resource)
                if permission.tool not in workload.actions:
                    raise ValueError("Workload permission tool must be in its actions")
        for rule in self.policies:
            scope(rule.scope)
            for role in rule.roles:
                ref("roles", role)
            for resource in rule.resource_ids:
                ref("resources", resource)
            if rule.approval_group:
                ref("groups", rule.approval_group)
            effective_engine = rule.condition_engine or self.rule_engine
            if rule.condition and effective_engine == "native":
                raise ValueError(
                    "condition requires rule_engine or condition_engine ('cel', 'cedar', 'rego', or 'opa')"
                )
        disclosure_keys = set()
        for rule in self.disclosures:
            ref("resources", rule.resource_id)
            ref("identities", rule.sender_id)
            ref("identities", rule.recipient_id)
            key = (rule.resource_id, rule.sender_id, rule.recipient_id, rule.destination)
            if key in disclosure_keys:
                raise ValueError("Ambiguous disclosure rule")
            disclosure_keys.add(key)
        return self


class ConfigurationError(ValueError):
    pass


def read_json(path):
    """Bound file size and reject duplicate keys, NaN and ambiguous JSON input."""

    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ConfigurationError(f"Duplicate JSON key: {key}")
            result[key] = value
        return result

    def constant(value):
        raise ConfigurationError("Non-finite JSON numbers are forbidden")

    try:
        with Path(path).open("rb") as stream:
            data = stream.read(1_048_577)
        if len(data) > 1_048_576:
            raise ConfigurationError("JSON file exceeds 1 MiB")
        return json.loads(
            data.decode("utf-8-sig"), object_pairs_hook=pairs, parse_constant=constant
        )
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        if isinstance(exc, ConfigurationError):
            raise
        raise ConfigurationError(f"Cannot read valid JSON: {path}") from exc


def read_config(path):
    """Load configuration from either TOML or JSON format with bounds check."""
    p = Path(path)
    if not p.exists() and not p.suffix:
        if p.with_suffix(".toml").exists():
            p = p.with_suffix(".toml")
        elif p.with_suffix(".json").exists():
            p = p.with_suffix(".json")

    suffix = p.suffix.lower()
    if suffix == ".toml":
        import tomllib

        try:
            with p.open("rb") as stream:
                data = stream.read(1_048_577)
            if len(data) > 1_048_576:
                raise ConfigurationError("Configuration file exceeds 1 MiB")
            document = tomllib.loads(data.decode("utf-8-sig"))
            canonical(
                document
            )  # Reject TOML dates and non-finite numbers, including nested values.
            return document
        except (
            OSError,
            UnicodeError,
            tomllib.TOMLDecodeError,
            SecurityError,
            RecursionError,
        ) as exc:
            if isinstance(exc, ConfigurationError):
                raise
            raise ConfigurationError(f"Cannot read valid TOML: {path}") from exc

    return read_json(p)


class ConfiguredPolicy(Policy):
    """Immutable snapshot. Replace it only while the service is stopped/quiescent."""

    def __init__(
        self,
        document: dict,
        *,
        rule_engines: RuleEngineRegistry | None = None,
        clock: Callable[[], float] = time.time,
    ):
        try:
            config = Configuration.model_validate(document).model_copy(deep=True)
        except ValidationError as exc:
            errors = [
                {"path": ".".join(map(str, e["loc"])), "message": e["msg"]}
                for e in exc.errors(include_input=False, include_url=False)
            ]
            raise ConfigurationError(json.dumps(errors, ensure_ascii=False)) from exc
        super().__init__(rules=(), **config.limits.model_dump())
        object.__setattr__(self, "_config", config)
        object.__setattr__(self, "_rule_engines", rule_engines or default_rule_engines())
        object.__setattr__(self, "_clock", clock)
        for name in (
            "projects",
            "users",
            "groups",
            "workloads",
            "roles",
            "resources",
            "identities",
        ):
            object.__setattr__(self, "_" + name, {v.id: v for v in getattr(config, name)})
        people = {
            i.id: Principal(
                config.tenant_id,
                i.user_id,
                i.workload_id,
                i.agent_id,
                tuple(p.id for p in config.projects),
                (),
            )
            for i in config.identities
        }
        object.__setattr__(self, "_people", people)
        object.__setattr__(self, "_by_key", {p.key: p for p in people.values()})
        object.__setattr__(
            self,
            "_identity_by_key",
            {people[i.id].key: i for i in config.identities},
        )
        object.__setattr__(self, "_version", digest(config.model_dump()))

    @classmethod
    def load(
        cls,
        path,
        *,
        rule_engines: RuleEngineRegistry | None = None,
        clock: Callable[[], float] = time.time,
    ):
        return cls(read_config(path), rule_engines=rule_engines, clock=clock)

    @property
    def version(self):
        return self._version

    @property
    def tenant_id(self):
        return self._config.tenant_id

    def document(self):
        return self._config.model_dump()

    def principal(self, identity_id):
        principal = self._people.get(identity_id)
        if principal is None or self.resolve_identity(principal.key) is None:
            raise SecurityError("IDENTITY_INACTIVE")
        return principal

    def resource_classification(self, resource_id):
        resource = self._resources.get(resource_id)
        classification = resource.attributes.get("classification", "internal") if resource else None
        if classification not in {"public", "internal", "confidential", "restricted"}:
            raise SecurityError("DATA_CLASSIFICATION_INVALID")
        return classification

    def disclosure(self, principal, resource_id, recipient_id, destination, project_id):
        resource = self._resources.get(resource_id)
        recipient = self.principal(recipient_id)
        if (
            resource is None
            or resource.project_id != project_id
            or not self.project_access(principal, project_id)
            or not self.project_access(recipient, project_id)
        ):
            raise SecurityError("DATA_DISCLOSURE_DENIED")
        for rule in self._config.disclosures:
            if (
                rule.resource_id == resource_id
                and rule.recipient_id == recipient_id
                and rule.destination == destination
                and self._people[rule.sender_id].key == principal.key
            ):
                classification = self.resource_classification(resource_id)
                return tuple(rule.fields), classification
        raise SecurityError("DATA_DISCLOSURE_DENIED")

    def resolve_identity(self, key):
        principal = self._by_key.get(key)
        return principal if principal and self._users[principal.subject_id].enabled else None

    def _scope(self, scope, project_id):
        project = self._projects.get(project_id)
        return bool(
            project
            and (
                (scope.kind == "tenant" and scope.id == self._config.tenant_id)
                or (scope.kind == "domain" and scope.id == project.domain_id)
                or (scope.kind == "project" and scope.id == project_id)
            )
        )

    def _member(self, principal, group_id):
        return principal.subject_id in self._groups[group_id].members

    def _roles_for(self, principal, project_id):
        if self.resolve_identity(principal.key) is None:
            return set()
        return {
            b.role_id
            for b in self._config.bindings
            if self._scope(b.scope, project_id)
            and (
                (b.subject.kind == "user" and b.subject.id == principal.subject_id)
                or (b.subject.kind == "group" and self._member(principal, b.subject.id))
            )
        }

    def project_access(self, principal, project_id):
        return bool(self._roles_for(principal, project_id))

    def _action_allowed(self, principal, project_id, action):
        roles = self._roles_for(principal, project_id)
        return bool(
            roles
            and action in self._workloads[principal.workload_id].actions
            and any(action in self._roles[r].actions for r in roles)
        )

    def can_create_task(self, principal, project_id):
        return self._action_allowed(principal, project_id, "tasks.create")

    def can_delegate(self, principal, project_id):
        return self._action_allowed(principal, project_id, "tasks.delegate")

    def can_review(self, principal, project_id, groups=()):
        return (
            self._action_allowed(principal, project_id, "tasks.review")
            and self._workloads[principal.workload_id].kind == "human"
            and self._users[principal.subject_id].kind == "human"
            and principal.agent_id is None
            and all(self._member(principal, g) for g in groups)
        )

    def can_view_task(self, principal, project_id):
        return self.can_review(principal, project_id) or self._action_allowed(
            principal, project_id, "tasks.read"
        )

    def _candidates(self, principal, tool, resource, project_id):
        roles = self._roles_for(principal, project_id)
        return [
            r
            for r in self._config.policies
            if tool in r.actions
            and self._scope(r.scope, project_id)
            and (not r.roles or roles.intersection(r.roles))
            and (not r.resource_ids or resource.id in r.resource_ids)
            and (r.resource_type is None or r.resource_type == resource.type)
        ]

    def _base(self, principal, tool, resource_id, project_id):
        resource = self._resources.get(resource_id)
        if resource is None or resource.project_id != project_id:
            return None
        if not self._action_allowed(principal, project_id, tool):
            return None
        permissions = self._workloads[principal.workload_id].permissions
        return (
            resource
            if any(p.tool == tool and p.resource == resource_id for p in permissions)
            else None
        )

    def allowed(self, principal, project_id=None):
        # Candidate capabilities only; dynamic conditions are checked on every action.
        result = set()
        for resource in self._config.resources:
            if project_id is not None and resource.project_id != project_id:
                continue
            for role in self._roles_for(principal, resource.project_id):
                for tool in self._roles[role].actions:
                    if not self._base(principal, tool, resource.id, resource.project_id):
                        continue
                    rules = self._candidates(principal, tool, resource, resource.project_id)
                    if any(r.effect == "allow" for r in rules) and not any(
                        r.effect == "deny"
                        and not r.principal_attributes
                        and not r.resource_attributes
                        and not r.argument_equals
                        and not r.condition
                        for r in rules
                    ):
                        result.add(Permission(tool, resource.id))
        return frozenset(result)

    def _principal_attributes(self, principal):
        merged = dict(self._users[principal.subject_id].attributes)
        merged.update(self._workloads[principal.workload_id].attributes)
        identity = self._identity_by_key.get(principal.key)
        if identity is not None:
            merged.update(identity.attributes)
        return merged

    def evaluate(
        self, principal, tool, resource, units, capabilities, *, project_id=None, arguments=None
    ):
        integer(units, "connector units")
        registered = self._base(principal, tool, resource, project_id)

        def denied(reason, rules=()):
            return Decision(Outcome.DENY, reason, self.version, tuple(r.id for r in rules))

        if registered is None:
            return denied("POLICY_DENIED")
        principal_attrs = self._principal_attributes(principal)
        matched = []
        for rule in self._candidates(principal, tool, registered, project_id):
            conditions = (
                (rule.principal_attributes, principal_attrs),
                (rule.resource_attributes, registered.attributes),
                (rule.argument_equals, arguments or {}),
            )
            if any(key not in actual for expected, actual in conditions for key in expected):
                return denied("POLICY_ATTRIBUTE_MISSING", [rule])
            if all(
                type(actual[key]) is type(value) and actual[key] == value
                for expected, actual in conditions
                for key, value in expected.items()
            ):
                if rule.condition:
                    engine_id = rule.condition_engine or self._config.rule_engine
                    roles = sorted(self._roles_for(principal, registered.project_id))
                    now = float(self._clock())
                    dt = datetime.fromtimestamp(now, tz=timezone.utc)
                    environment = dict(self._config.environment_attributes)
                    environment.update(
                        {
                            "tenant_id": self._config.tenant_id,
                            "timestamp": now,
                            "hour_utc": dt.hour,
                            "weekday_utc": dt.weekday(),
                        }
                    )
                    ctx = RuleEvaluationContext(
                        principal={
                            "tenant_id": principal.tenant_id,
                            "subject_id": principal.subject_id,
                            "kind": self._workloads[principal.workload_id].kind,
                            "workload_id": principal.workload_id,
                            "agent_id": principal.agent_id,
                            "project_ids": list(principal.project_ids),
                            "roles": roles,
                            "groups": sorted(
                                g.id
                                for g in self._config.groups
                                if principal.subject_id in g.members
                            ),
                            "attributes": principal_attrs,
                        },
                        action=tool,
                        resource={
                            "id": registered.id,
                            "type": registered.type,
                            "project_id": registered.project_id,
                            "attributes": dict(registered.attributes),
                        },
                        arguments=dict(arguments or {}),
                        units=units,
                        capabilities=tuple(sorted(capabilities)),
                        project_id=project_id,
                        environment=environment,
                    )
                    try:
                        passed = self._rule_engines.evaluate(
                            engine_id,
                            rule.id,
                            rule.condition,
                            ctx,
                            policy_text=self._config.rule_policies.get(rule.id),
                        )
                    except SecurityError as exc:
                        return denied(exc.code, [rule])
                    if not passed:
                        continue
                matched.append(rule)
        if any(r.effect == "deny" for r in matched):
            return denied("EXPLICIT_DENY", matched)
        if not matched:
            return denied("POLICY_DENIED")
        if any(units > r.max_units for r in matched):
            return denied("ACTION_LIMIT_EXCEEDED", matched)
        if any(not set(r.required_capabilities).issubset(capabilities) for r in matched):
            return denied("CAPABILITY_UNAVAILABLE", matched)
        approval = any(r.approval_required for r in matched)
        groups = tuple(sorted({r.approval_group for r in matched if r.approval_group}))
        return Decision(
            Outcome.REQUIRE_APPROVAL if approval else Outcome.ALLOW,
            "HUMAN_REVIEW_REQUIRED" if approval else "POLICY_ALLOWED",
            self.version,
            tuple(r.id for r in matched),
            groups,
        )
