<p align="center">
  <img src="imgs/abloex.png" alt="AbloEx" width="96">
</p>

# AbloEx User Guide

[English](user_guide.md) | [Simplified Chinese](user_guide_cn.md) · [Home](../README.md) · [Configuration reference](configuration.md)

Applies to the current repository implementation. This guide is designed for multi-agent application developers and enterprise platform security architects. It details how AbloEx resolves critical security challenges in autonomous agent deployments: who can execute, which resources can be affected, whether authority can be delegated downward, when human approval is strictly required, how cumulative budgets are atomically locked, and how execution results are verified with tamper-proof audit trails.

---

## 1. Enterprise Production Pain Points: Why Autonomous Multi-Agent Systems Need AbloEx

In LLM-driven multi-agent architectures, granting raw enterprise credentials (database connection strings, payment API keys, cloud infrastructure roles) directly to autonomous agents introduces severe systemic risks. Traditional perimeter defenses (such as API gateways, WAFs, or system prompt constraints) exhibit fundamental structural vulnerabilities against self-directed agents:

1. **Confused Deputy & Lateral Privilege Escalation**:
   - *Pain point*: Untrusted external inputs (customer tickets, incoming emails, retrieved web content) can deliver indirect prompt injections, hijacking internal office or customer support agents to laterally penetrate networks and invoke database mutation or signing tools.
   - *AbloEx resolution*: The kernel strictly binds identity to an immutable four-tuple `Principal`. Regardless of how the agent is manipulated by prompt injections, any attempt to access resources outside its explicit `project_ids` scope is immediately blocked at the admission layer with `POLICY_DENIED`.
2. **Smurfing and Salami Slicing Attacks**:
   - *Pain point*: Conventional threshold checks (such as requiring approval only when a single transfer exceeds \$1,000) are trivial for malicious agents to bypass. An attacker splits a large transfer into 5,000 micro-calls of \$999 each, draining the treasury in seconds.
   - *AbloEx resolution*: **All-ancestor cumulative budget locks (`max_units` and `max_calls`)**. Quota governance covers the entire delegation subtree. Resource consumption across all child agents is aggregated and decremented in real time, immediately triggering `BUDGET_EXCEEDED` as soon as the cumulative limit is reached.
3. **High-Concurrency Race Conditions (TOCTOU Exploits)**:
   - *Pain point*: Asynchronous agent pipelines can fire hundreds of concurrent tool requests simultaneously, exploiting the time gap between check and debit in traditional microservices to overspend budgets.
   - *AbloEx resolution*: Kernel quota verification, reservation, and decrement operations run inside strict exclusive row-level database transactions, ensuring atomic concurrency safety.
4. **Approval Forgery and Self-Approval**:
   - *Pain point*: A compromised agent may tamper with approval callback flags or call the approval endpoint directly to self-authorize its own high-risk actions.
   - *AbloEx resolution*: **Kernel-enforced anti-self-approval**. Non-human agent identities calling the approval API are physically blocked at the kernel layer (`REVIEWER_REQUIRED`), mandating that high-risk actions must be authorized by an independent, authenticated human supervisor.
5. **Permit Replay and Double Spending from Retries**:
   - *Pain point*: Downstream network timeouts cause blind retry loops, submitting previously approved credentials multiple times and leading to duplicate orders or double payments.
   - *AbloEx resolution*: **Single-use Ed25519 cryptographic permit locks**. The state machine transitions the permit to `DISPATCHED` prior to dispatching external calls, intercepting any repeated submissions via idempotent cache or aborting with `PERMIT_REPLAY`.
6. **Execution Environment Escape and Host Jailbreak**:
   - *Pain point*: When agents generate and execute Python, Bash, Node, or SQL scripts, prompt injections coerce malicious code into escaping application boundaries, executing system calls, probing internal ports, querying cloud metadata services (`169.254.169.254`), reading host credentials, or leveraging privileged containers to take over host infrastructure.
   - *AbloEx resolution*: **Dual-track governed sandboxing and lightweight MicroVM hardware isolation**. Untrusted code is fully decoupled from the host: `DockerRunner` enforces physical network disconnection (`network_disabled=True`), forbids host directory mounts and socket exposure, and pins immutable image digests; high-risk tasks are routed to `MicroVMRunner` (Kata Containers / gVisor) for hardware-assisted guest kernel isolation validated by cryptographic `RuntimeQualification` tokens.
7. **Compliance Audit Black Holes and Repudiation**:
   - *Pain point*: Conventional application logs are plain text or mutable JSONL files that privileged administrators can modify or truncate, failing SOX, SOC2, and financial regulatory standards.
   - *AbloEx resolution*: **In-transaction hash-chained audit trails** anchored by external Ed25519 signed checkpoints (WORM storage), delivering mathematically verifiable, non-repudiable proof of execution history.

---

## 2. Core Entities and Multi-Tier Zero-Trust Governance Model

AbloEx implements a multi-tier convergent zero-trust authorization model:

```mermaid
flowchart TD
    T[Tenant] --> D[Business domain]
    D --> P[Project]
    P --> R[Controlled resource]
    U[Human user or service account] --> G[Group]
    G --> B[Scoped role binding]
    U --> B
    B --> A[Allowed action set]
    W[Workload capability ceiling] --> E[Effective authority]
    A --> E
    R --> E
    E --> K[Task tree and ancestor grants]
    S --> X[Single-use Ed25519 permit]
    K --> S[Current policy and HITL conditions]
```

- **Tenant**: The outermost physical isolation boundary. One configuration snapshot governs one independent tenant.
- **Business Domain**: Logical grouping of related business concerns (for example, `commerce` or `research`).
- **Project**: The operational unit of resource ownership and task isolation (for example, `demo` or `lab`).
- **User and Group**: A human subject (`kind = "human"`) or service account. A group is a flat collection of users (such as `refund-reviewers`). Group membership alone grants no authority without an explicit binding.
- **Workload**: A registered physical operational entity (human CLI, autonomous agent process, or background worker). Workloads define action whitelists and exact tool/resource capability ceilings.
- **Identity (Principal)**: The authoritative combination of `User + Workload + optional Agent ID`. Issued by the trusted authentication layer; **the kernel never trusts self-reported agent identities**.
- **Controlled Resource**: A strongly-typed, immutable business entity (for example, `order:1001`).
- **Policy**: Admission rules, human-in-the-loop thresholds, maximum single-action units, and explicit deny rules defined in standard TOML files.

Effective authority is the strict intersection: **Scoped Roles ∩ Workload Ceiling ∩ Resource Policy ∩ All Ancestor Grants**. Explicit deny takes precedence, and any out-of-boundary invocation is immediately rejected.

---

## 3. Quickstart and Environment Diagnostics

Ensure your environment runs Python 3.11+. Execute the following from the repository root:

```powershell
# 1. Create and activate virtual environment (Windows PowerShell)
python -m venv .venv

# 2. Install package in editable mode
.\.venv\Scripts\python.exe -m pip install -e .

# 3. Run diagnostic self-check
.\.venv\Scripts\python.exe -m abloex doctor

# 4. Validate standard TOML policy syntax and entity references
.\.venv\Scripts\python.exe -m abloex policy validate config/enterprise.toml

# 5. Offline compliance simulation and policy explanation (expected: REQUIRE_APPROVAL)
.\.venv\Scripts\python.exe -m abloex policy explain config/enterprise.toml --request config/refund-request.toml
```

*(Linux / macOS users can replace paths with `./.venv/bin/python`)*.

The `doctor` command verifies the current Python runtime, standard library `tomllib` support, `cryptography` library availability, and local state directory permissions.

---

## 4. Enterprise Production Implementation Guide

### Practice 1: Confused Deputy Defense & Cross-Project Isolation

In multi-agent collaborative workflows, office automation agents must never laterally access production settlement systems.

In [config/enterprise.toml](../config/enterprise.toml), developers are strictly scoped to the `commerce` domain or `demo` project:

```python
from abloex import Permission, SecurityError
from demos.business.app import create_demo_service

# Initialize governance service with enterprise TOML policy
service, people = create_demo_service(".abloex_data/guide_demo", policy_path="config/enterprise.toml")
alice_owner = people["owner"]

# Attempt to access resources outside authorized project scope
malicious_permission = Permission("infra.reboot", "server:production-vault")
try:
    # Policy engine identifies that Alice lacks scope in project 'production'
    service.create_task(alice_owner, "production", "Malicious Pivot", [malicious_permission])
except SecurityError as e:
    print(f"Security interception: {e}")  # Intercepted with POLICY_DENIED
```

### Practice 2: Monotonic Attenuation & Cumulative Budget Locks (Anti-Smurfing)

When a supervisor agent (Alice) delegates tasks to worker agents (Reader/Executor), child permissions and budgets can only monotonically attenuate:

```python
# 1. Supervisor creates a root task with 1,000 unit budget and 2 calls maximum
read_perm = Permission("orders.read", "order:1001")
refund_perm = Permission("orders.refund", "order:1001")
task = service.create_task(
    alice_owner, "demo", "Order Processing", 
    [read_perm, refund_perm], 
    max_calls=2, max_units=1000
)

# 2. Delegate to read-only agent (Reader)
# Attenuation contract: strictly orders.read, calls=1, units=0
grant_reader = service.delegate(
    alice_owner, task["grant_id"], people["reader"],
    [read_perm], max_calls=1, max_units=0
)

# 3. If Reader attempts orders.refund or exceeds call limits, the kernel blocks it immediately
```

### Practice 3: Independent Human-in-the-Loop Approval & Anti-Self-Approval

High-risk business actions (such as disbursements and refunds) mandate independent human compliance review:

```python
# 1. Executor agent proposes a 500-unit refund action
action = service.propose(
    people["executor"], task["task_id"], task["grant_id"],
    "orders.refund", "order:1001", {"amount": 500},
    expected_version=1, idempotency_key="refund-tx-001"
)

# 2. Attempt to execute without approval -> immediately suspended by kernel
try:
    service.execute(people["executor"], action["action_id"])
except SecurityError as e:
    print(e)  # Raises APPROVAL_REQUIRED

# 3. Compromised agent attempts to self-approve via review API -> kernel rejects physically
try:
    service.decide_approval(people["executor"], action["approval"]["id"], approve=True, expected_version=1)
except SecurityError as e:
    print(e)  # Raises REVIEWER_REQUIRED (agents cannot approve)

# 4. Standard workflow: approved by qualified human reviewer (Bob) from verified session
service.decide_approval(people["reviewer"], action["approval"]["id"], approve=True, expected_version=1)

# 5. Execution succeeds with recursive data masking applied to output
result = service.execute(people["executor"], action["action_id"])
print("Refund succeeded:", result)
```

### Practice 4: Secure Business Connector Development & Downstream Idempotent Reconciliation

Business tools must implement the standardized connector contract and guarantee idempotency:

```python
from abloex.connectors import Connector, ExecutionContext, NoEffectError

class SecurePaymentConnector(Connector):
    tool = "orders.refund"
    version = "1.0.0"

    def validate(self, arguments: dict) -> None:
        if "amount" not in arguments or arguments["amount"] <= 0:
            raise ValueError("Amount must be a positive integer")

    def cost(self, arguments: dict) -> int:
        # Return business quota units consumed by this action (matched against max_units)
        return int(arguments["amount"])

    def execute(self, context: ExecutionContext, arguments: dict) -> dict:
        # Pass context.operation_id to downstream payment gateway as idempotent transaction token
        # Validate context.expected_version to prevent concurrent mutation conflicts
        return {
            "order_id": context.resource,
            "refunded": arguments["amount"],
            "status": "SUCCEEDED"
        }
```

---

## 5. Multi-Protocol Ecosystem Ingress (HTTP Gateway, MCP, LangGraph, ADK)

AbloEx provides non-invasive control plane adapters enabling agents across languages and orchestration frameworks to integrate governance:

### 5.1 Authenticated HTTP REST Security Gateway (Go / Rust / Node.js)
Provides Bearer Token authenticated governance endpoints for non-Python agents:
```bash
# Start local security gateway service (listening on 127.0.0.1:8080)
python -m demos.http_gateway

# Run automated multi-role test client verifying end-to-end delegation flow
python -m demos.http_gateway --client
```
For endpoint schemas and token configuration, see [HTTP Security Gateway Guide](../demos/http_gateway/README.md).

### 5.2 Model Context Protocol (MCP) Standard Adapter
Exposes the AbloEx governance kernel as a standard Anthropic MCP tool server:
```python
from abloex.adapters.mcp import create_stdio_server

# Bind governance service to target agent principal and run stdio protocol
server = create_stdio_server(service, people["executor"])
# server.run_stdio()
```

### 5.3 LangGraph and Google ADK Orchestration Ingress
Seamlessly insert interruption and approval nodes into state graphs, and integrate Google Model Armor content security filters. See the [Ecosystem Integrations & Observability Guide](security_integrations.md) for full configuration details.

---

## 6. Governed Code Execution Sandboxes: Docker and MicroVM Hardware Isolation

In many autonomous multi-agent applications, beyond invoking structured APIs, agents frequently generate and execute dynamic code (such as data transformations, automated scripting, and analytical workloads). Executing untrusted code inside the agent host process or developer container via `eval()` or `subprocess.run()` invites catastrophic host compromise upon encountering indirect prompt injection.

AbloEx places physically isolated execution sandboxes (`abloex.runners`) downstream of the authorization kernel, combining minimal resource footprints with defense-in-depth isolation:

### 6.1 Ephemeral Container Sandbox (DockerRunner / `sandbox.exec`)

For standard scripting and analytical execution tasks, `DockerRunner` implements strict ephemeral lifecycle governance:

- **Air-Gapped Network Isolation**: Containers are provisioned with `network_disabled = True`, physically terminating all network interfaces to block data exfiltration, internal port scanning, and reverse shell attempts.
- **Zero Host Bind Mounts**: Mounts to host directories or privileged sockets (such as `/var/run/docker.sock`) are strictly forbidden, eliminating host privilege escalation vectors.
- **Immutable Digest Pinning**: Only trusted base images pinned to explicit SHA-256 digests (e.g., `python:3.11-slim@sha256:...`) are admitted, preventing supply-chain poisoning.
- **Ephemeral Teardown and Minimal Resource Limits**: Strict cgroups limits bound CPU and memory usage, with millisecond-precision timeouts enforcing immediate container teardown upon completion.

### 6.2 Hardware-Assisted MicroVM Isolation (MicroVMRunner / `sandbox.microvm`)

For multi-tenant workloads, unverified third-party binaries, or high-risk financial code execution, AbloEx routes execution to lightweight virtual machines powered by Kata Containers or gVisor:

- **Dedicated Guest Kernel Boundary**: Unlike conventional containers that share the host kernel, MicroVMs assign an independent guest kernel and virtualized hypervisor boundary to each execution, eliminating shared kernel exploits and syscall escape vectors.
- **Cryptographic Attestation (Runtime Qualification Token)**: Before dispatching tasks, the control plane audits host hardware virtualization support (VT-x / AMD-V) and issues a time-bounded `RuntimeQualification` credential. Non-attested nodes cannot accept high-risk execution.
- **Recursive Secret Redaction**: Regardless of output generated inside the sandbox, standard output and error streams pass through the `Redactor` engine to sanitize secrets into `[REDACTED]` before returning to the agent context.

---

## 7. Structured Security Logging and Tamper-Proof Audit Chaining (SIEM & WORM Anchoring)

AbloEx delivers end-to-end security auditability and observability aligned with enterprise compliance standards (SOC 2, SOX, ISO 27001):

### 7.1 Structured JSON Security Logging for SIEM

The `abloex.security_logger` module outputs single-line JSON log events designed for immediate ingestion by enterprise SIEMs (Splunk, Datadog, Elasticsearch):

```python
import logging
from abloex.security_logger import configure_security_logging

# Configure structured security logging to file or standard output
logger = configure_security_logging(
    level=logging.INFO,
    log_file="security_events.log",
)
```

Each log entry includes ISO timestamps, log level, a distinct `security_event` identifier, and sanitized contextual metadata. Sensitive credentials (private keys, API tokens) are automatically purged to `[REDACTED]` before serialization.

### 7.2 Task-Level SHA-256 Merkle Chain Verification

The AbloEx kernel records every task lifecycle event in an in-transaction hash-chained audit trail:

```python
# Query complete audit events for a target task
events = service.audit(principal, task_id)

for event in events:
    print(f"[{event['sequence']}] {event['kind']}: prev_hash={event['prev_hash']} -> hash={event['record_hash']}")
```

Each record computes a SHA-256 digest over `prev_hash:event_id:timestamp:task_id:principal:kind:metadata`. Any retrospective alteration, reordering, or event insertion breaks the chain and raises `AUDIT_CHAIN_INVALID`.

### 7.3 Cryptographic Checkpoint Anchoring on WORM Storage

To prevent privileged database administrators from retroactively tampering with historical logs, AbloEx issues Ed25519-signed checkpoint tokens that can be committed to external immutable storage (WORM):

```python
from abloex.audit_export import create_checkpoint, verify_checkpoint

# 1. Generate an Ed25519-signed checkpoint token for the current task audit state
checkpoint_token = create_checkpoint(service, principal, task_id)
# Store checkpoint_token in external WORM storage or an isolated security ledger

# 2. Independent compliance auditors verify the chain offline
verification = verify_checkpoint(service, principal, task_id, checkpoint_token)
assert verification["valid"] is True
```

### 7.4 Transactional Outbox Engine for Reliable SIEM Export

The `AuditExporter` employs a transactional outbox pattern to guarantee at-least-once delivery of audit events to downstream enterprise log sinks:

```python
from abloex.audit_export import AuditExporter

def enterprise_siem_sink(event_payload: dict):
    # Forward to SOC Kafka, Elasticsearch, or SIEM ingest endpoint
    pass

exporter = AuditExporter(store, enterprise_siem_sink, lease_seconds=60)
# Periodically executed by workers or scheduled maintenance tasks
result = exporter.flush(limit=100)
print(f"Delivered {result['delivered']} audit records successfully")
```

---

## 8. Security Interception Error Codes & Troubleshooting Reference

| Error Code | Root Cause Analysis | Standard Mitigation & Resolution |
| :--- | :--- | :--- |
| `POLICY_DENIED` | Current principal role or project scope lacks permission on target resource | Check principal `project_ids`, role action sets, and workload capability ceiling |
| `EXPLICIT_DENY` | Matched explicit `effect = "deny"` rule in policy | Explicit deny has highest priority; verify resource status flags or frozen tags |
| `BUDGET_EXCEEDED` | Cumulative `max_units` or `max_calls` exceeded across delegation subtree | Check for high-frequency micro-calls (smurfing) or expand root task budget |
| `REVIEWER_REQUIRED` | Non-human agent identity attempted to invoke approval interface | Review API calls require authenticated `kind = "human"` reviewer identities |
| `APPROVAL_REQUIRED` | High-risk action has not received human compliance sign-off | Transition workflow to pending state; await review approval before execution |
| `APPROVAL_STALE` | Policy snapshot changed or approval window expired before permit consumption | Changes to policy or timeout invalidate pending permits; re-submit proposal |
| `PERMIT_REPLAY` | Re-submitting an already dispatched or expired Ed25519 execution permit | Verify downstream retry loops; retrieve results from kernel idempotent cache |
| `PRIVILEGE_ESCALATION` | Child agent attempted to request permissions exceeding parent grant | Adhere to monotonic attenuation; child grants must be strict subsets of parent |
| `IDEMPOTENCY_CONFLICT` | Different action arguments submitted with identical idempotency key | Maintain strict idempotent semantics; assign unique idempotency keys to modified calls |
