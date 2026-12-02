# Authorization Configuration Reference

[English](configuration.md) | [Simplified Chinese](configuration_cn.md) · [User guide](user_guide.md)

The supplied templates use TOML for readable configuration with comments. Strict JSON input is also supported. Both formats validate against the same schema and authorization rules.

Preconfigured templates:
- **Enterprise Policy**: [`config/enterprise.toml`](../config/enterprise.toml)
- **Personal Workspace**: [`config/personal.toml`](../config/personal.toml)
- **Explanation Request**: [`config/refund-request.toml`](../config/refund-request.toml)

## Commands

Use your virtual environment's Python:

```bash
# 1. Validate syntax and referential integrity
python -m abloex policy validate config/enterprise.toml

# 2. Offline preview of compliance outcome (produces no side effects)
python -m abloex policy explain config/enterprise.toml --request config/refund-request.toml

# 3. Print the JSON Schema for editor auto-completion
python -m abloex policy schema
```

`validate` prints `valid` and the configuration digest. `schema` prints JSON Schema to stdout for editor integration. Both successful validation and successful explanation exit 0; malformed files or dangling references exit 2. An explained `DENY` or `REQUIRE_APPROVAL` is a successful evaluation and exits 0: inspect `outcome` instead of treating exit status as permission.

Files must be UTF-8 encoded, at most 1 MiB. Duplicate keys, non-finite numbers (NaN/Infinity), unknown fields, duplicate entity IDs, and dangling references are strictly rejected.

## TOML syntax excerpt

This excerpt is incomplete; use config/enterprise.toml for a runnable configuration.

```toml
schema_version = 1
tenant_id = "local"

# 1. Domain and Project Isolation
[[domains]]
  id = "commerce"

[[projects]]
  id = "demo"
  domain_id = "commerce"

# 2. Principals & Users
[[users]]
  id = "alice"
  kind = "human"

[[users]]
  id = "bob"
  kind = "human"

# 3. Independent Human Reviewers
[[groups]]
  id = "refund-reviewers"
  members = ["bob"]

# 4. Workload Separation (Human CLI vs Autonomous Agent)
[[workloads]]
  id = "cli"
  kind = "human"
  actions = ["tasks.create", "tasks.delegate", "orders.read", "orders.refund"]

[[workloads]]
  id = "agent-worker"
  kind = "agent"
  actions = ["orders.refund"]
  permissions = [{ tool = "orders.refund", resource = "order:1001" }]
```

## Top-level objects

| Field | Meaning |
| --- | --- |
| `schema_version` | Required integer `1` |
| `tenant_id` | Required exact tenant ID; one tenant per snapshot |
| `domains` | `[{"id":"commerce"}]`; flat scope boundaries |
| `projects` | `[{"id":"demo","domain_id":"commerce"}]` |
| `users` | `{id, kind?, enabled?, attributes?}`; kind `human` (default) or `service`; enabled defaults true |
| `groups` | `{id, members:[user_id]}`; optional, defaults empty; no nested groups |
| `workloads` | `{id, kind, actions, permissions?, attributes?}`; kind `human`, `agent` or `service` |
| `identities` | `{id, user_id, workload_id, agent_id?, attributes?}`; ID is a trusted adapter alias |
| `roles` | `{id, actions:[action_id]}` |
| `bindings` | `{id, subject:{kind,id}, role_id, scope:{kind,id}}` |
| `resources` | `{id, project_id, type, attributes?}` |
| `policies` | Resource action rules described below |
| `rule_engine` | Optional global rule engine: `"native"` (default), `"cel"`, `"cedar"`, `"rego"`, or `"opa"` |
| `rule_policies` | Optional inline external policy map (keyed by rule ID, for Cedar / Rego packs), included in policy digest |
| `environment_attributes` | Optional trusted environment attribute map (e.g., `region = "us-east"`) |
| `limits` | Optional global limits described below |
| `disclosures` | Optional sender/recipient/destination/field rules; default empty (deny disclosure) |

All entity collections except `groups` and `disclosures` are required, though empty collections are legal and grant nothing. IDs are nonempty strings of at most 256 characters, with no control characters. Entity IDs are unique within each collection; resource IDs are unique across the tenant snapshot. Tool/resource comparisons are exact and case-sensitive. A literal `*` has no wildcard meaning.

An identity's fingerprint comprises tenant/user/workload/agent, not its alias, roles or groups. Fingerprint duplicates are rejected. An agent workload requires `agent_id`; human/service workloads prohibit it. A human workload requires a human user. A service workload may act for a registered human or service account but can never provide human approval. Disabled users cannot resolve or exercise their identities.

`Principal.roles` and `Principal.project_ids` are compatibility metadata and are not authoritative under `ConfiguredPolicy`. Use current scoped checks; do not build application authorization from those fields. Legacy Python `Policy` still trusts them.

## Roles, groups and scope

```json
{
  "id": "commerce-operators",
  "subject": {"kind": "group", "id": "operators"},
  "role_id": "operator",
  "scope": {"kind": "domain", "id": "commerce"}
}
```

`subject.kind` is `user` or `group`. `scope.kind` is `tenant`, `domain` or `project`; its ID must resolve in the same snapshot. Tenant bindings apply to every project in that tenant, domain bindings to projects in that domain, project bindings only to that project. Group membership is not itself a role. Roles contain exact action IDs, not privileges implied by the role's name.

Framework control actions:

| Action | Behavior |
| --- | --- |
| `tasks.create` | Create tasks/request root grants, subject to business permission checks |
| `tasks.delegate` | Delegate a held grant; parent bounds and target permissions still apply |
| `tasks.read` | Inspect project tasks, action details, results and audit events |
| `tasks.review` | Inspect project tasks and decide approvals; requires human identity, self-review rules and required groups |

Both scoped user role and workload `actions` must contain the control action. Owners/active grant holders retain visibility of their task through that relationship while they have current project membership. Cancellation and revocation are relationship checks, not separate configurable control actions. There is no management, wildcard administrator or audit-only action in this release. Policy rules below govern connector actions, not these four control actions.

For a connector action such as `orders.refund`, the user's scoped role must contain the action; workload `actions` must also contain it, and workload `permissions` must explicitly contain the tool/resource pair:

```json
{
  "id": "agent-worker",
  "kind": "agent",
  "actions": ["orders.refund"],
  "permissions": [{"tool":"orders.refund","resource":"order:1001"}]
}
```

Even when acting for an operator, this workload cannot create tasks, read other orders, approve or delegate. Adding a role alone cannot bypass the workload ceiling.

## Resources

```json
{
  "id": "order:1001",
  "project_id": "demo",
  "type": "order",
  "attributes": {"environment":"demo","status":"active","currency":"USD"}
}
```

Domain is derived from the resource's project. `attributes` defaults to `{}` and supports string, integer and boolean values only. Attributes come from the trusted operator/backend, never an agent's request. No implicit inheritance or attribute merging occurs.

The resource registry belongs to the active policy snapshot. For changing business attributes, update trusted configuration or have the connector enforce live business state at the final effect boundary. The framework does not automatically query a resource inventory. Do not treat static `status=active` as a substitute for the connector's current status/version check.

## Resource policy rules

```json
{
  "id": "review-refunds",
  "effect": "allow",
  "actions": ["orders.refund"],
  "scope": {"kind":"project","id":"demo"},
  "resource_type": "order",
  "resource_attributes": {"environment":"demo"},
  "max_units": 1000,
  "approval_required": true,
  "approval_group": "refund-reviewers"
}
```

| Field | Default / semantics |
| --- | --- |
| `id`, `effect`, `actions`, `scope` | Required. Effect `allow` or `deny`; nonempty list of exact connector actions |
| `roles` | `[]`: no extra role filter. Otherwise at least one current scoped role must match |
| `resource_ids` | `[]`: all registered resources satisfying other selectors. Otherwise exact listed IDs |
| `resource_type` | `null`: any type; otherwise exact type |
| `principal_attributes` | `{}`: exact equality conditions on merged trusted subject attributes (`User` < `Workload` < `Identity`) |
| `resource_attributes` | `{}`: exact equality conditions on trusted resource metadata |
| `argument_equals` | `{}`: exact equality conditions on top-level connector-validated arguments |
| `condition` | `null`: optional ABAC expression or policy query evaluated by `rule_engine` or `condition_engine` |
| `condition_engine` | `null`: optional per-rule engine override (`"cel"`, `"cedar"`, `"rego"`, or `"opa"`) |
| `max_units` | `0`: per-action maximum. Set explicitly for nonzero-cost actions |
| `required_capabilities` | `[]`: all listed strings must be declared by the trusted connector/backend |
| `approval_required` | `false`; true requires an eligible human approval |
| `approval_group` | `null`; when set must reference a group and requires `approval_required=true` |

Rule scope/action/role/resource ID/type selectors first identify relevant rules. Missing keys in a relevant rule's principal/resource attribute or argument conditions **deny the action** with `POLICY_ATTRIBUTE_MISSING`, even if another rule would allow it. Existing keys with nonmatching values cause that rule not to match. Equality is type-sensitive: `true`, `1` and `"1"` are different. When `condition` is set, the kernel synchronously evaluates the 4-tuple ABAC context (`principal`, `resource`, `args`/`units`, `environment`) in-process via the configured cloud rule engine (Google CEL, AWS Cedar, or Microsoft Regorus/OPA Rego); missing packages or evaluation errors fail closed with `RULE_ENGINE_UNAVAILABLE` or `RULE_EVALUATION_ERROR`.

### Full ABAC + RBAC Example (Google CEL / AWS Cedar / Microsoft Regorus)

```toml
rule_engine = "cel" # Options: "native" | "cel" | "cedar" | "rego" | "opa"

[environment_attributes]
  region = "us-east"

[[users]]
  id = "alice"
  [users.attributes]
    department = "finance"
    clearance = 3

[[policies]]
  id = "abac-refund-window"
  effect = "allow"
  actions = ["orders.refund"]
  roles = ["operator"] # Compatible with RBAC role filtering
  max_units = 1000
  approval_required = true
  approval_group = "refund-reviewers"
  [policies.scope]
    kind = "project"
    id = "demo"
  [policies.principal_attributes]
    department = "finance"
  condition = "principal.attributes.clearance >= 3 && args.amount <= 500 && environment.region == 'us-east'"
```

Any matching deny produces `EXPLICIT_DENY`. Without a matching allow, the result is `POLICY_DENIED`. Matching allow rules combine conservatively: cost must satisfy every maximum, all backend capabilities must exist, and any approval requirement applies. The reviewer must belong to **every** named approval group across matching rules and ancestor decisions. This is one reviewer in the intersection of groups, not multiple approvals; an empty eligible intersection cannot be approved. Deny rules cannot carry nonzero limits or execution/approval obligations.

Required backend capabilities are declarations by trusted connector code. They do not automatically implement isolation or test a runtime. Qualify the backend separately.

## Global limits

| `limits` field | Default | Meaning |
| --- | --- | --- |
| `allow_self_approval` | `false` | Allow originating human to review through a human identity; never makes an agent eligible |
| `max_task_calls` | `100` | Maximum root call budget requested per task |
| `max_task_units` | `100000` | Maximum root unit budget per task |
| `max_grant_seconds` | `3600` | Maximum requested grant lifetime |
| `max_delegation_depth` | `3` | Maximum requested root depth, range 0–32 |
| `approval_seconds` | `600` | Approval record validity from creation |
| `permit_seconds` | `60` | Unused execution-permit validity |

All numeric limits are integers. Unit/depth limits may be zero; other limits must be positive. Values other than depth are bounded at 10^12. These are ceilings, not defaults injected into every task request. For example, with `max_delegation_depth=0`, pass `delegation_depth=0` explicitly when creating a task; the service's usual request default is 2. Task call/unit defaults are 10/1000 and task lifetime defaults to 3600 seconds.

Grant permissions, expiry, depth and budgets only narrow. Executing a child charges all ancestors atomically. Cost is determined by the registered connector; `max_units` in a preview request does not exist and cannot override cost. Amounts in the order demo use smallest currency units; costs in other connectors need not represent money.

## Explanation requests and deployment

[`config/refund-request.toml`](../config/refund-request.toml) contains:

```toml
identity = "executor"
project_id = "demo"
tool = "orders.refund"
resource = "order:1001"
units = 500
capabilities = []

[arguments]
  amount = 500
```

Required fields are identity/project/tool/resource; arguments defaults `{}`, units `0`, capabilities `[]`. Output contains `preview_only`, `outcome`, `reason`, `policy_version`, `matched_policies`, `approval_groups`. A missing/inactive identity is a request error. Preview trusts the supplied example units/capabilities and does not load a connector, stored task/grants, existing approval, remaining budgets or live business state. It cannot authorize execution.

The version is a digest of the complete validated snapshot with defaults included. Object key order is irrelevant; list order can change the digest even when decision semantics stay the same. Validate and restart/drain all instances consistently to apply a new snapshot. File edits do not auto-reload. PolicyRegistry supports transactional snapshot publication; see [security integrations](security_integrations.md). There is no automatic external identity synchronization. Do not switch a running application back to legacy `Policy` to recover from a denial.

The demo gateway reads `ABLOEX_POLICY_FILE` at startup. Its mock connector expects tenant `local`, project `demo`, `order:1001`, tools `orders.read`/`orders.refund`, and identity aliases `owner`, `reader`, `executor`, `reviewer`. The framework itself is not restricted to those identifiers. Register real identities and connectors in your own application instead of broadening the demo's authority.

Disclosure rules participate in the policy version. See [data and memory integration](security_integrations.md#data-disclosure-and-memory) for identity/resource references, classification and field limitations.
