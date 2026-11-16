# Security integrations

[English](security_integrations.md) | [Simplified Chinese](security_integrations_cn.md)

Applies to the current repository implementation. Integrations are optional; core authorization does not depend on an agent framework or a telemetry backend. Install only the required extras using your virtual environment, for example `python -m pip install -e '.[adk,identity,otel,postgres]'`.

## Agent frameworks

SDK, HTTP, MCP, LangGraph and ADK use the same service. The host binds a trusted principal, task, grant, tool and resource; the model supplies business arguments. Calls that bypass this service are neither governed nor automatically observed.

```python
from abloex.adapters.tools import GovernedTool
bound = GovernedTool(service, principal, task_id, grant_id,
                     "orders.refund", "order:1001", expected_version=1)
result = bound.invoke({"amount": 500}, invocation_id="host-call-123")
# REQUIRES_APPROVAL: send the action to a separate authenticated human reviewer.
# After approval: bound.resume(result["action_id"])

# Optional ADK adapter:
from abloex.adapters.adk import create_adk_tool
adk_tool = create_adk_tool(bound, name="request_refund")
```

ADK supplies invocation/function-call IDs through its tool context. Reusing an ID with changed arguments conflicts. Do not also register the unrestricted business function. ADK confirmation is not AbloEx approval. The tool adapter does not automatically inspect ordinary ADK model calls; route model traffic through a governed `ModelGateway` when needed.

MCP binds one trusted identity and exposes no approval tool. LangGraph checkpoints store action references; resume data cannot grant approval. Protect checkpoint and session access in the host. Remote MCP OAuth and a universal agent discovery/monitoring service are not included.

## Content guards and model calls

`GuardPipeline` distinguishes `clean`, `flagged`, `failed` and `uninspected`. Required failed/unsupported checks raise `CONTENT_UNINSPECTED`, including in observe mode. Block mode rejects findings; redact mode requires all detectors to accept the replacement; observe mode permits flagged content while emitting metadata. Clean content never grants authority.

```python
from abloex.content import GuardPipeline, LocalRuleGuard
local_guard = GuardPipeline([LocalRuleGuard()])
# AbloEx(..., input_guard=local_guard, output_guard=local_guard)
```

Tool input checks run during proposal and execution-related reauthorization. The service does not silently rewrite approved arguments. A changed input-guard version requires a new action. If output is blocked after an effect succeeds, the content is withheld and execution stays `SUCCEEDED`; do not retry the effect.

`ModelGateway` is a `model.generate` connector with a host-bound provider callable, destination, classification and input/output guards. Register its permissions like any tool. The callable owns credentials, timeouts and downstream idempotency. Classification must match the trusted resource classification. Current budgets count calls/connector units, not actual model tokens.

`LocalRuleGuard` is a small English/Chinese deterministic rule set and pattern redaction. It is not complete DLP or a semantic injection detector. It does not cover arbitrary documents, images or encoded attacks. The [offline pipeline](../demos/security_pipeline/README.md) demonstrates its actual behavior without a real model.

### Optional Model Armor text adapter

```python
from abloex.plugins.model_armor import ModelArmorGuard
armor = ModelArmorGuard(
    template="projects/YOUR_PROJECT/locations/us-central1/templates/YOUR_TEMPLATE",
    policy_revision="reviewed-template-v1",
    access_token=trusted_google_access_token_provider,
    required_filters=("piAndJailbreakFilterResult",),
)
cloud_guard = GuardPipeline([armor], remote_destinations=[armor.destination],
                           remote_classifications=["public", "internal"])
```

The host must explicitly authorize the detector destination and data classifications. Resource classification comes from trusted configuration, defaulting to `internal`. Remote scanning is a disclosure: guards inspect the submitted text; a local guard listed first does not automatically sanitize before remote transmission. Use a separate local cleaning step if required.

Required filter keys must match the reviewed template. Partial, failed, skipped or missing required results block. This adapter supports text/JSON, not multimodal inputs or provider-transformed output. Update `policy_revision` whenever a remote template changes; a mutable template name is not a cryptographic configuration pin. Requests use the template's [regional endpoint](https://docs.cloud.google.com/model-armor/data-residency), reject redirects and bound HTTP time/response size. Live credentials, regional behavior and detection quality need separate qualification.

## JWT identity and policy updates

`JWTAuthenticator` verifies tokens against administrator-supplied public JWKS, pinned issuer/audience, explicit asymmetric algorithms, expiry, lifetime, subject, token ID and client/workload binding. It does not implement browser login or follow token-supplied key URLs. Token roles/tenant claims do not grant authority.

```python
from abloex.plugins.identity import JWTAuthenticator
from abloex.adapters.http import create_app
identity = JWTAuthenticator(
    issuer="https://idp.example", audience="abloex", jwks=trusted_jwks,
    bindings={("employee-123", "commerce-client"): "owner"},
    policy_provider=lambda: service.policy, store=service.store,
)
app = create_app(service, authenticator=identity)
# Trusted administration only:
# identity.replace_keys(new_verified_jwks)
# identity.revoke(token_jti, expires=token_expiry)
```

Default maximum token lifetime is 900 seconds. Key rotation must use the pinned IdP's trusted management path; overlapping old/new keys is an operator decision. Revocations persist and reject subsequent authentication; they do not cancel an already admitted operation. No automatic JWKS refresh, directory synchronization or revocation cleanup is included. Use TLS and ingress limits in deployment.

`PolicyRegistry(store, tenant_id).publish(document, expected_revision=N, actor=admin_id)` validates and atomically activates an immutable snapshot. Initial revision is 0; stale concurrent publication fails. Authenticate administrators before calling this SDK. Configure every instance with `AbloEx(..., policy_registry=registry)`. Each mutation reads the active snapshot in its admission transaction. Old approvals/permits become stale; already-dispatched effects may complete. File-only configuration instead requires coordinated restart. Keep connector, guard and signing-key configuration consistent across instances.

## Data disclosure and memory

In addition to tool authority, `DataExport` requires a registered sender, recipient, destination and field list. For example, append this to an otherwise complete TOML policy:

```toml
[[disclosures]]
id = "finance-report"
resource_id = "order:1001"
sender_id = "owner"
recipient_id = "reviewer"
destination = "finance"
fields = ["balance"]
```

Both identities must have project access. Fields are exact top-level scalar keys; nested data needs separate registered resources. The source loader is bound to tenant/project/resource. Destinations have allowed classifications and a trusted `send(recipient_alias, data, operation_id)` callable. That callable must bind aliases to verified accounts, reject caller-controlled URLs/redirects and handle idempotency. Receipts omit the payload. Unknown delivery is not automatically retried or declared successful.

`MemoryWrite` uses versioned structured key/value records: first write uses `expected_version=None`, updates require the current version. `MemoryRead` also requires a disclosure to the calling identity with destination `memory.read`. Cached reads recheck field permissions. Public action views hide memory-write bodies, but DB records retain original content and arguments; protect storage, backups and operator access separately. This is not a vector-store/RAG ACL integration.

## Storage, recovery and independent audit

`PostgresStore(dsn, schema="abloex")` is optional; protect the DSN and use verified TLS for remote databases. Framework writes use a schema-scoped advisory transaction lock. SQLite remains the local default. There is no automatic migration, HA provisioning or worker scheduler.

`service.reconcile_execution(task_owner, action_id)` leases an uncertain execution and asks the connector for read-only downstream evidence. It never re-executes or refunds budget. Missing evidence stays uncertain. Query implementations must tolerate duplicate reconciliation after lease expiry.

`AuditExporter(store, sink).flush()` delivers committed outbox rows at least once. The sink must persist before returning and deduplicate `event_id`; retries, retention and global ordering are operator-managed. Store the latest token from `create_checkpoint(service, principal, task_id)` in an independent archive and compare using `verify_checkpoint`. This detects corruption/deletion of the anchored prefix, not completeness after the latest anchor or compromise of both signer and archive.

## OpenTelemetry and suspicious activity

Install `.[otel]`, then run `python -m demos.security_pipeline --otel` for real SDK console traces/logs with no network export. For an existing host SDK:

```python
from abloex.observability import SuspiciousActivityPlugin
from abloex.plugins.opentelemetry import OpenTelemetryPlugin
plugin = OpenTelemetryPlugin(tracer_provider=traces, meter_provider=metrics,
                             logger_provider=logs)
# AbloEx(..., plugins=[SuspiciousActivityPlugin(), plugin])
```

`traces`, `metrics` and `logs` are SDK providers configured by the host with its approved exporters. They are not created automatically by environment variables. For OTLP, choose a trusted endpoint and configure the [standard Python SDK exporters](https://opentelemetry.io/docs/languages/python/instrumentation/). The example [Collector configuration](../demos/security_pipeline/collector.yaml) is local-only; container bindings and TLS/authentication require deployment configuration.

| Signal | Use |
| --- | --- |
| `abloex.<operation>` span | Trace governed lifecycle calls |
| `abloex.security.events` counter | Counts by event, operation and outcome |
| `abloex.operation.duration` histogram | Operation duration, seconds |
| `SECURITY_ALERT` log | Replay, tampering, self-approval, content/disclosure blocks or repeated denials |
| `OUTPUT_WITHHELD` log | Content unavailable; the business effect may already have succeeded |

Default suspicious-activity threshold: five denials in 60 seconds, up to 1,000 identity windows per process. Cross-instance correlation belongs in your monitoring backend. Restart clears local windows. Alerts do not approve actions, revoke credentials or trust external spans as authority.

This plugin attaches reason codes and pseudonymous identity hashes, not raw prompts, arguments, tokens, results or exception messages. Hashes remain correlatable; review retention and other host instrumentors separately. Metric labels exclude identity/task/resource IDs. Synchronous plugin failures increment `service.observers.failures`; asynchronous exporter failures need SDK monitoring. Plugin code is trusted and slow plugins can add latency: use bounded queues/timeouts. Telemetry may be sampled/dropped and cannot replace the independent audit archive. Rejected requests produce monitoring metadata, not a committed task-state transition.
