<p align="center">
  <img src="imgs/abloex.png" alt="AbloEx" width="96">
</p>

# AbloEx Technical Architecture and Security Specification

[English](technical_architecture.md) | [Simplified Chinese](technical_architecture_cn.md)

Applies to the current repository implementation. This document describes implemented system behavior, mathematical security contracts, and deployment responsibilities.

---

## 1. Architectural Overview and Design Philosophy

AbloEx is an authoritative **zero-trust authorization, monotonic delegation attenuation, human-in-the-loop approval, and controlled execution kernel** designed for autonomous multi-agent applications in high-risk domains (such as automated fund disbursements, core infrastructure operations, and governed data flows).

In multi-agent systems, large language models (LLMs) perform natural language understanding and task planning. However, **models must never serve as the root of security authorization**. AbloEx physically decouples planning from authorization: agents may propose action arguments, but whether an action is permitted, what budget limits apply, and whether qualified human sign-off is mandatory are strictly decided by the deterministic AbloEx zero-trust kernel.

```mermaid
flowchart TD
    subgraph Ingress["1. Ingress & Framework Adapters"]
        A1["Python Native SDK"]
        A2["Remote Agents via HTTP Gateway"]
        A3["Tool Integration via Model Context Protocol / MCP"]
        A4["Orchestration Adapters (LangGraph / Google ADK)"]
    end

    subgraph Governance["2. AbloEx Core Governance Kernel"]
        B1["Identity Resolution & Principal Binding"]
        B2["Policy Decision Engine (ConfiguredPolicy ABAC/RBAC)"]
        B3["Monotonic Delegation Attenuation Engine"]
        B4["Content Safety Gateways (Content Guards / Model Armor)"]
        B5["Independent Human-in-the-Loop Review"]
        B6["Single-Use Execution Permit Signing (Ed25519)"]
    end

    subgraph Storage["3. Storage & Audit Pipeline"]
        C1["Strict Consistency State Machine (SQLite / PostgreSQL)"]
        C2["In-Transaction Hash-Chained Audit Events"]
        C3["Transactional Outbox & Signed Checkpoints"]
        C4["Observability & Anomaly Probes (OpenTelemetry / SIEM)"]
    end

    subgraph Execution["4. Controlled Execution Boundary"]
        D1["Trusted Business Connectors"]
        D2["Isolated Execution Runners (Docker / MicroVM / Kata)"]
        D3["Recursive Secret Redaction (safe_result)"]
        D4["Downstream Reconciliation & Lease Locks"]
    end

    A1 & A2 & A3 & A4 --> B1
    B1 --> B2 --> B3 --> B4
    B4 -->|Approval Required| B5
    B4 -->|Direct / Approved| B6
    B5 --> B6
    B2 & B3 & B5 & B6 <--> C1
    C1 --> C2 --> C3
    C1 --> C4
    B6 --> D1 & D2
    D1 & D2 --> D3
    D3 --> C1
    D1 -.-> D4
```

### 1.1 Multi-Agent Lifecycle & Physical Three-Plane Separation Architecture

In enterprise deployments, multi-agent pipelines collaborate dynamically (lead planning, task decomposition, tool calls, and result aggregation). The fundamental architectural shift introduced by AbloEx is the **physical separation of Business Planning, Authoritative Control, and Governed Execution**:

#### Architecture Pattern 1: Traditional Multi-Agent Workflow (Conflated Business & Data Planes, No Control Plane)

In traditional multi-agent systems without AbloEx, agents handle high-level task planning while directly holding production credentials to mutate backend databases and APIs. Because business planning and data execution are conflated in the same process, a single prompt injection compromises the entire enterprise:

```mermaid
flowchart TD
    subgraph TraditionalWorkflow["[Traditional Multi-Agent System] (Business & Data Conflated, No Control Plane)"]
        direction TB
        User(["External User / Untrusted Input"]) --> LeadAgent("Lead Planning Agent (Supervisor)")
        LeadAgent -->|"Decompose & delegate tasks"| WorkerAgent("Worker Agent<br/>(Holds Production Secrets)")
        WorkerAgent -->|"Direct tool calls / Script execution"| ToolSet["Local Tool Runtime / Scripts (No Isolation)"]
        ToolSet -->|"Direct mutation / Fund transfers"| Production[("Production Systems<br/>Bank / Core DB / Cloud API")]
    end

    subgraph ThreatBox["[Critical Security Vulnerabilities] (Unprotected Execution)"]
        direction TB
        T1["Confused Deputy (Lateral pivot via prompt injection)"]
        T2["Smurfing / Salami Attacks (Sub-threshold micro-calls)"]
        T3["Self-Approval (Agent forges approval callback)"]
        T4["Permit Replay (Network retries cause double-spending)"]
        T5["Credential Leakage (Keys leaked in debug logs & tool errors)"]
    end

    WorkerAgent -.->|"Directly exposed to"| ThreatBox
    ToolSet -.->|"Compromises boundary"| ThreatBox

    style TraditionalWorkflow fill:none,stroke:#ef4444,stroke-width:2px,stroke-dasharray: 5 5;
    style ThreatBox fill:none,stroke:#dc2626,stroke-width:2px,stroke-dasharray: 4 4;
```

---

#### Architecture Pattern 2: AbloEx Governed Architecture: Three Planes and Lifecycle Interception Flow

With AbloEx, organizations enforce three clear operational boundaries: the **Enterprise Multi-Agent System**, the **Newly Deployed AbloEx Control Plane**, and the **Governed Execution & Isolation Sandbox Plane (MicroVM / Docker Hardware Isolation)**. Through distinct node geometries (rounded rectangles for agents, standard rectangles for kernel modules, double borders for connectors and sandboxes, and cylinders for databases) and styled arrows, the diagram concisely depicts how AbloEx intervenes across every critical step:

```mermaid
flowchart TD
    %% External Actors and Infrastructure
    User(["Business User / External Request"])
    LLM{{"Foundation LLM<br/>Claude / GPT / Gemini"}}
    HumanReviewer(["Independent Human Reviewer<br/>Compliance Console"])
    ProdDB[("Production Enterprise Systems<br/>Core DB / Banking / Cloud APIs")]

    %% Big Box 1: Enterprise Multi-Agent System
    subgraph BizPlane["[Enterprise Multi-Agent System] (Zero Code Modification)"]
        direction TB
        LeadAgent("Lead Planning Agent (Supervisor / Planner)")
        SubAgent1("Sub-Agent 1: Analyst (Reader / Investigator)")
        SubAgent2("Sub-Agent 2: Executor (Operator / Dispatcher)")
        MCP(["MCP Protocol Layer (Model Context Protocol)"])

        LeadAgent -->|"Decompose tasks"| SubAgent1
        LeadAgent -->|"Decompose tasks"| SubAgent2
        SubAgent2 -->|"Propose tool action"| MCP
    end

    %% Big Box 2: Newly Deployed AbloEx Control Plane
    subgraph AbloExPlane["[Newly Deployed AbloEx Control Plane] (Authoritative Security Kernel)"]
        direction TB
        G1["1. Principal Identity & Scope Admission"]
        G2["2. Monotonic Attenuation (Grant)"]
        G3["3. Ancestral Quota Lock (Anti-Smurfing)"]
        G4{"4. Policy Evaluation: HITL Triggered?"}
        G5["5. Single-Use Ed25519 Permit Issuer"]
        ExecRoute{"Dispatch Routing"}
        AuditEngine["7. In-Transaction Hash Chain Audit and Log Engine"]

        G1 ==> G2 ==> G3 ==> G4
        G4 ==>|"Standard action"| G5
        G5 ==> ExecRoute
    end

    %% Big Box 3: Governed Execution & Isolation Sandbox Plane
    subgraph DataPlane["[Governed Execution & Isolation Sandbox Plane] (Key Vault & Physical Isolation)"]
        direction TB
        Connector[["Governed Connector (Sole Holder of Production Secrets)"]]
        Sandbox[["Execution Sandbox (MicroVM / Docker Hardware Isolation)"]]
        Redactor["Sensitive Data Redaction Engine (Recursive Redaction)"]
        AuditDB[("Tamper-Proof Audit Store (SHA-256 Merkle / WORM)")]
        SIEM(["Enterprise SIEM / OpenTelemetry / SOC"])
    end

    %% Native Business Dataflow (Thin Solid Arrows)
    User -->|"Submit request"| LeadAgent
    LeadAgent <-->|"Planning & reasoning"| LLM
    SubAgent1 <-->|"Data analysis"| LLM
    SubAgent2 <-->|"Parameter deduction"| LLM
    MCP -->|"Return safe result"| SubAgent2
    SubAgent2 -->|"Report progress"| LeadAgent
    SubAgent1 -->|"Report analytics"| LeadAgent
    LeadAgent -->|"Deliver response"| User

    %% AbloEx Non-Invasive Interventions (Dashed Arrows)
    LeadAgent -.->|"Intervention 1: Register Principal"| G1
    SubAgent2 -.->|"Intervention 2: Verify monotonic Grant"| G2
    MCP -.->|"Intervention 3: Transparent ActionSpec redirect"| G3
    Redactor -.->|"Intervention 6: Recursive redaction (Safe Result)"| MCP

    %% Authoritative Control & Production/Sandbox Dispatch (Thick Arrows)
    G4 ==>|"Intervention 4: High-risk suspension"| HumanReviewer
    HumanReviewer ==>|"Independent review sign-off"| G5
    ExecRoute ==>|"Business API / Payment calls"| Connector
    ExecRoute ==>|"Code / Script execution (sandbox.exec)"| Sandbox
    Connector ==>|"Intervention 5: Execute with production secrets"| ProdDB
    ProdDB ==>|"Return raw data"| Redactor
    Sandbox ==>|"Networkless execution (No host mounts / Anti-escape)"| Redactor

    %% Audit & Security Logging Lineage (Thick Double & Dashed Arrows)
    Redactor ==>|"Execution summary and event stream"| AuditEngine
    AuditEngine ==>|"Intervention 7: In-transaction atomic append"| AuditDB
    AuditEngine -.->|"SIEM structured JSON log stream"| SIEM

    %% Boundary styles
    style BizPlane fill:none,stroke:#2563eb,stroke-width:2px,stroke-dasharray: 5 5;
    style AbloExPlane fill:none,stroke:#16a34a,stroke-width:2px,stroke-dasharray: 5 5;
    style DataPlane fill:none,stroke:#ea580c,stroke-width:2px,stroke-dasharray: 5 5;
```

> **Node Geometry & Arrow Semantics**:
> - **Node Shape Distinction**:
>   - **Three Large Dashed Boxes**: Blue dashed boundary enclosing enterprise multi-agent workflows; Green dashed boundary enclosing the AbloEx zero-trust control plane; Orange dashed boundary enclosing governed connectors and isolation sandboxes.
>   - **Rounded Rectangles `( ... )`**: Cognitive agents (reasoning only; zero production credentials).
>   - **Standard Rectangles `[ ... ]`**: Authoritative AbloEx kernel governance checkpoints and audit engines.
>   - **Double-Bordered Boxes `[[ ... ]]`**: Governed business connector (isolated key vault) and **Execution Sandbox (MicroVM / Docker hardware isolation environment)**.
>   - **Diamonds `{ ... }`**: Policy rule decision gates (direct dispatch vs human review) and invocation routing.
>   - **Cylinders `[( ... )]`**: Enterprise core databases and banking/cloud backends, as well as the **tamper-proof audit store (SHA-256 Merkle / WORM storage)**.
>   - **Pill Shapes `([ ... ])`**: External systems and human actors (enterprise users, human compliance reviewers, MCP tool protocol layers, and external enterprise SIEM / SOC platforms).
> - **Arrow Style Distinction**:
>   - **Thin Solid Arrows (`──>`)**: Native business dataflow (natural language reasoning, sub-agent decomposition, and final response delivery).
>   - **Dashed Arrows (`┈┈>`)**: AbloEx non-invasive interception layer (transparent MCP redirection, Principal registration, safe result delivery, and asynchronous SIEM log streaming).
>   - **Thick Double Arrows (`══>`)**: Authoritative control plane enforcement, production/sandbox execution, and atomic in-transaction audit chaining (state machine transitions, human compliance sign-off, and permit-authorized execution).

#### Key Security Intervention Checkpoints:
1. **Planning and Admission (G1)**: The lead agent is cryptographically bound to an authenticated four-tuple `Principal` with explicit project scopes, shutting down unauthorized lateral movement at the root.
2. **Monotonic Attenuation (G2)**: When sub-tasks are delegated, permissions and budgets obey the monotonic convergence contract $\text{Scope}(Child) \subseteq \text{Scope}(Parent)$, eliminating privilege escalation by sub-agents.
3. **Proposal & Version Locking (G3)**: Intercepts tool calls, validates JSON schemas, and binds optimistic concurrency control versions (`expected_version`) to prevent in-flight parameter manipulation.
4. **All-Ancestor Quota Locking (G4)**: Executes inside an exclusive database transaction to atomically check and decrement cumulative budgets (`max_units` and `max_calls`) across the entire delegation hierarchy, defeating smurfing and concurrency TOCTOU race conditions.
5. **Kernel Anti-Self-Approval (G5/G6)**: High-risk operations (such as disbursements or infrastructure modifications) physically reject non-human agent callers (`REVIEWER_REQUIRED`), mandating sign-off by authenticated human compliance officers in independent sessions.
6. **Single-Use Ed25519 Permit Lock (G7)**: Emits short-lived cryptographic execution permits and atomically advances state to `DISPATCHED` prior to dispatching external calls, eliminating network replay attacks and double spending.
7. **Governed Connector Isolation & Redaction (G8)**: Production database credentials and payment keys remain isolated inside registered connectors; tool results undergo recursive secret redaction before returning to agent memory.
8. **Tamper-Evident Merkle Auditing (G9)**: Every lifecycle event is chained via SHA-256 Merkle hashes, producing immutable records that satisfy SOC 2, ISO 27001, and financial regulatory standards.

---

## 2. Agent Identity Binding and Cryptographic Principal Fingerprints

### 2.1 The Immutable Principal Tuple

In AbloEx, an agent is neither a loose session identifier nor a shared service token. Instead, it is treated as a **first-class entity bound cryptographically and verified against an immutable policy snapshot**.

Every task creation, delegation, action proposal, and execution consumption must present an authoritative `Principal`:

```python
@dataclass(frozen=True)
class Principal:
    tenant_id: str                          # Physical tenant isolation boundary
    subject_id: str                         # Legal human responsible subject (User/Human)
    workload_id: str                        # Workload template and execution profile
    agent_id: str | None = None             # Specific unique agent instance identifier
    project_ids: tuple[str, ...] = ("default",) # Permitted project namespaces
    roles: tuple[str, ...] = ("operator",)      # Bound RBAC role assignments
```

Every Principal has a deterministic, globally unique fingerprint derived via SHA-256:

$$\text{Principal.key} = \text{SHA-256}(\text{tenant\_id} \parallel \text{subject\_id} \parallel \text{workload\_id} \parallel (\text{agent\_id} \lor \text{""}))$$

### 2.2 Startup Configuration Snapshot & Identity Integrity

Identities are loaded at startup from an immutable configuration snapshot and strictly validated using Pydantic schemas. Self-claimed identities in request payloads are disregarded:
- **Strict Mutuality between Agents and Humans**: `workload.kind == "agent"` and `identity.agent_id is not None` are logically equivalent and enforced. Agent workloads must have a unique `agent_id`; human workloads are forbidden from carrying an `agent_id`.
- **Human Accountability Binding**: An agent's `subject_id` must bind directly to an authentic human user (e.g., Alice), ensuring every automated action traces back to a legally accountable human sponsor.
- **Global Fingerprint Uniqueness**: Duplicate `(user_id, workload_id, agent_id)` combinations are strictly forbidden across the policy snapshot, eliminating confused deputy substitution attacks.

---

## 3. Five-Tier Privilege Hierarchy

AbloEx enforces a 5-tier privilege hierarchy from physical workload profile down to invocation budgets. Permissions can only narrow monotonically at each tier:

```mermaid
flowchart TD
    subgraph L1["Tier 1: Workload Profile Boundary (Workload Kind)"]
        W1["Human Workload (Human Users)"]
        W2["Agent Workload (Autonomous Agents)"]
        W3["Service Workload (System Services)"]
        W1 -.->|Exclusive Authority| P1["tasks.review (Human Approval Decision)"]
        W2 -.->|Hardcoded Kernel Block| P2["Forbidden from reviewing actions"]
    end

    subgraph L2["Tier 2: Workload Capability Ceiling"]
        C1["Analyst Agent: Capped at orders.read"]
        C2["Executor Agent: Capped at orders.refund"]
        C3["Ceiling Violation: Proposing actions beyond ceiling yields POLICY_DENIED"]
    end

    subgraph L3["Tier 3: Three-Level Scope RBAC"]
        S1["Tenant Scope"] --> S2["Domain Scope (e.g., commerce)"] --> S3["Project Scope (e.g., demo)"]
    end

    subgraph L4["Tier 4: Resource & Attribute ABAC"]
        R1["Exact Tool Name + Resource Identifier Match"]
        R2["Preconditions: resource_attributes (e.g., status == active)"]
        R3["Risk Thresholds: Single-action unit cap max_units"]
        R4["Interception Gate: approval_required == true"]
    end

    subgraph L5["Tier 5: Runtime Delegation Attenuation (Monotonic Shrinking)"]
        D1["Remaining invocation counter (max_calls) decrements"]
        D2["Cumulative budget units (max_units) charged across ancestors"]
        D3["Validity window (ttl_seconds) can only shrink, never extend"]
        D4["Delegation depth (delegation_depth) decrements to 0 (forking blocked)"]
    end

    L1 --> L2 --> L3 --> L4 --> L5
```

### 3.1 Mathematical Contract of Effective Permissions

For any principal $P$ attempting an action $T$ on resource $R$, the effective permission set $\text{EffectivePermissions}(P, T, R)$ is defined as the strict intersection across all five tiers:

$$\text{EffectivePermissions} = \text{RoleBindings}(P) \cap \text{WorkloadCeiling}(P) \cap \text{ResourcePolicy}(T, R) \cap \bigcap_{G \in \text{Ancestors}} \text{GrantPermissions}(G)$$

- **Explicit Deny Precedence**: Any matching rule with `effect = "deny"` takes absolute precedence and terminates evaluation immediately.
- **Exact Identification**: Tool and resource identifiers are compared strictly as literal strings; `*` does not act as a regex wildcard, preventing path traversal through pattern ambiguity.

---

## 4. Defense Against Advanced AI Agent Attack Vectors

In hot-wallet disbursements, large-scale financial transfers, and privileged DevOps operations, attackers attempt sophisticated exploitation chains. AbloEx provides five purpose-built defenses:

```mermaid
flowchart TD
    subgraph Attacks["Advanced Multi-Agent Exploitation Vectors"]
        M1["Vector 1: Smurfing / Salami Slicing<br/>5,000 automated micro-withdrawals of 1.99 BTC to bypass human sign-off"]
        M2["Vector 2: Concurrency Race Condition (TOCTOU)<br/>1,000 concurrent requests in 1ms exploiting uncommitted database state"]
        M3["Vector 3: Confused Deputy & Key Exfiltration<br/>Prompt injection induces support agent to read signing keys and export"]
        M4["Vector 4: Approval Spoofing<br/>Malicious prompt commands agent to approve its own high-risk proposal"]
        M5["Vector 5: Stale Permit Replay<br/>Interception and replay of previously approved execution permits"]
    end

    subgraph Defenses["AbloEx Purpose-Built Defenses"]
        D1["Defense 1: Ancestral Cumulative Budget Lock (max_units)<br/>Lifecycle-wide consumption cap; excess triggers BUDGET_EXCEEDED"]
        D2["Defense 2: Strict Row-Level Transaction Serialization<br/>Atomic budget deduction across ancestors blocks concurrent race"]
        D3["Defense 3: Cryptographic Project Boundaries + Redaction<br/>Cross-zone proposals rejected; keys wiped to [REDACTED]"]
        D4["Defense 4: Anti-Self-Approval & Separation of Duties<br/>Agent approval attempts blocked at kernel level with REVIEWER_REQUIRED"]
        D5["Defense 5: Single-Use Signed Ed25519 Permits<br/>State transitions to DISPATCHED; repeated presentations trigger PERMIT_REPLAY"]
    end

    M1 -->|Targets Single-Transaction Thresholds| D1
    M2 -->|Targets Asynchronous Database Lag| D2
    M3 -->|Targets Loose Network/File Boundaries| D3
    M4 -->|Targets Monolithic Permission Sets| D4
    M5 -->|Targets Inadequate Permit Lifecycles| D5
```

### 4.1 Detailed Defense Mechanisms

1. **Defense 1: Ancestral Cumulative Budget Lock (`max_units` and `max_calls`)**
   - Naive guardrails evaluate risk only on individual transactions. Attackers bypass this by issuing thousands of micro-transactions under the human-review threshold (e.g., 5,000 withdrawals of 1.99 BTC).
   - AbloEx grants govern **the cumulative budget across the entire task lifecycle**. Sub-agents share their parent's budget quota. The moment cumulative usage reaches the ceiling, the kernel halts execution with `BUDGET_EXCEEDED`.
2. **Defense 2: In-Transaction Atomicity (Anti-TOCTOU)**
   - Systems that execute "query sum -> check -> insert" asynchronously suffer from time-of-check to time-of-use (TOCTOU) race conditions when concurrent requests hit simultaneously.
   - AbloEx dispatches operations within strict, serialized database transactions. Ancestor budgets are locked and updated atomically, preventing concurrent balance drain.
3. **Defense 3: Cryptographic Boundaries and Recursive Redaction**
   - Developer workstation agents in `office-dev` are strictly isolated from `core-settlement`. Cross-project action proposals fail immediately with `POLICY_DENIED`.
   - Before any tool output leaves the execution sandbox, `safe_result` recursively scrubs responses, replacing raw private keys, seed phrases, and secrets with `[REDACTED]`.
4. **Defense 4: Anti-Self-Approval and Separation of Duties**
   - Policies enforce `human_required = true` with eligible reviewer group bindings.
   - The kernel hardcodes a physical rejection of any agent principal attempting to review proposals (`REVIEWER_REQUIRED`), ensuring only designated human officers can authorize high-risk actions.
5. **Defense 5: Single-Use Signed Ed25519 Permits**
   - Every dispatched execution requires a cryptographically signed, short-lived Ed25519 Permit.
   - The kernel transitions the state machine to `DISPATCHED` before invoking external tools. Reusing an already-dispatched permit immediately triggers a `PERMIT_REPLAY` security alert.

---

## 5. Action State Machine and Execution Lifecycle

Tool invocations follow a deterministic, unidirectional state machine:

```mermaid
stateDiagram-v2
    [*] --> PREPARED: propose action with immutable arguments digest
    PREPARED --> APPROVAL_REQUIRED: policy triggers approval threshold
    PREPARED --> DISPATCHED: policy permits immediate execution
    APPROVAL_REQUIRED --> APPROVED: authorized human officer approves
    APPROVAL_REQUIRED --> REJECTED: rejected by human / invalidated by policy change
    REJECTED --> [*]
    APPROVED --> DISPATCHED: permit verified, ancestral budget charged
    DISPATCHED --> SUCCEEDED: connector reports success, output sanitized
    DISPATCHED --> FAILED: connector raises NoEffectError
    DISPATCHED --> UNKNOWN: timeout or unconfirmed downstream state
    UNKNOWN --> RECONCILED: read-only downstream evidence resolves uncertainty
    RECONCILED --> SUCCEEDED
    SUCCEEDED --> [*]
    FAILED --> [*]
```

### 5.1 Execution Status Semantics

| State | Security Semantics and Invariants |
| :--- | :--- |
| `PREPARED` | Action proposal created, arguments and policy version digested; no physical side effects. |
| `APPROVAL_REQUIRED` | High-risk action suspended pending independent human review in an authorized console. |
| `DISPATCHED` | Permit consumed, ancestor budgets charged atomically, external connector invocation initiated. |
| `SUCCEEDED` | Connector completed successfully; outputs sanitized via `safe_result` before storage. |
| `FAILED` | Connector raised `NoEffectError` proving no external state was modified; charged budget refunded. |
| `UNKNOWN` | Network connection severed or downstream service timed out; **blind retries are forbidden**. |

- **Replay Prevention**: The database does not use soft boolean flags. Uniqueness is enforced through primary keys and immutable state transitions. Calling `execute` with an existing `idempotency_key` returns the recorded execution result without triggering repeated tool invocations.
- **Downstream Reconciliation**: When an action enters `UNKNOWN`, the task owner acquires a mutual-exclusion lease and invokes `reconcile_execution`. The connector performs read-only downstream queries to verify whether the effect occurred before altering status.

### 5.2 Governed Execution Sandboxes: Docker and MicroVM Hardware Isolation

In dynamic agent workflows, agents frequently generate and execute untrusted Python code, shell scripts, or parsing routines (e.g. data analysis, patch verification, web data processing). Executing arbitrary code directly in the agent host process or shared Pod container exposes host environment variables (cloud credentials, Kubernetes SA tokens) and risks kernel 0-day container escapes.

AbloEx enforces a **dual-track governed execution boundary**:
- **Structured Business APIs and Asset Transfers**: Dispatched through **Governed Connectors**; agents retain zero secrets in memory.
- **Dynamic Code and Shell Execution (`sandbox.exec` / `sandbox.microvm`)**: Mandatory redirection to **Governed Isolation Sandboxes**.

#### 1. Container-Level Networkless Isolation (Docker Runner: `sandbox.exec`)
- **Strict Network Isolation**: Containers launch with `--network none` enforced at the driver level, preventing reverse shells, telemetry exfiltration, or lateral network traversal.
- **Zero Host Mounts**: Prohibits mounting host directories or shared workspaces, eliminating symlink traversal attacks across tenant boundaries.
- **Immutable Image Hash Pinning**: Container images must specify explicit cryptographic digests (`image@sha256:...`), preventing image poisoning and supply-chain tampering.
- **Resource Limits and Watchdog Circuit Breakers**: Strictly bounds memory, CPU cores, and execution timeouts (`timeout_seconds`), preventing infinite loops and compute denial-of-service.

#### 2. Hardware-Level MicroVM Isolation (MicroVM Runner: `sandbox.microvm`)
For multi-tenant cloud environments or mission-critical workloads, AbloEx qualifies OCI runtimes including Kata Containers (QEMU / Cloud-Hypervisor / Firecracker) and gVisor (`runsc`):
- **Hardware-Assisted Virtualization (VT-x / AMD-V)**: Allocates a dedicated guest kernel per sandbox instance.
- **Kernel-Level Escape Immunity**: Even if malicious code compromises the sandbox Linux kernel, it cannot breach the hypervisor barrier to access the host physical kernel.
- **Operator Attestation (`RuntimeQualification`)**: Cryptographically binds daemon configurations, SHA-256 runtime digests, and expiration timestamps, preventing unauthorized runtime downgrade.

Outputs from both Docker and MicroVM sandboxes are filtered through the **Recursive Redaction Engine**, sanitizing private keys, API keys, and access tokens before returning to agent memory.

---

## 6. Tamper-Proof Audit Chain and Cryptographic Anchoring

### 6.1 In-Transaction Hash-Chained Audit Events

All action proposals, approval decisions, and dispatch events are written to the `audit_events` table within the same local database transaction. Each event contains a cryptographic link to its predecessor:

$$\text{record\_hash} = \text{SHA-256}(\text{prev\_hash} \parallel \text{event\_id} \parallel \text{timestamp} \parallel \text{task\_id} \parallel \text{principal} \parallel \text{kind} \parallel \text{metadata})$$

Any unauthorized row modification, deletion, or reordering breaks the mathematical hash chain and is detected during verification.

### 6.2 Cryptographic Checkpoint Anchoring

To defend against privileged database administrators attempting tail truncation attacks:
- `create_checkpoint()` captures the current chain head hash `head_hash` and total event count `sequence_count`, signing them with an independent audit private key via Ed25519.
- The signed checkpoint is published asynchronously to external write-once-read-many (WORM) storage or external timestamping authorities.
- `verify_checkpoint()` verifies the entire audit log against the signed anchor in milliseconds.

---

## 7. Cloud-Native Kubernetes Deployment Topologies

The physical deployment topology determines security isolation, signing key surface, latency, and operational coupling:

```mermaid
flowchart TD
    subgraph PatternA["Pattern A: Same-Pod Sidecar (Local Proxy)"]
        subgraph PodA["Agent Pod (Shared Network Namespace)"]
            AgentA["Agent Container"]
            SidecarA["AbloEx Sidecar (Local Interceptor)"]
            AgentA -->|127.0.0.1 / UDS Low Latency| SidecarA
        end
    end

    subgraph PatternB["Pattern B: Central Gateway Service (Recommended)"]
        subgraph AppNS["App Namespace"]
            AgentB["Agent Pods (Python / Go / Node.js)"]
        end
        subgraph SecNS["Restricted Security Namespace"]
            GatewayB["AbloEx Gateway Cluster (Deployment + HPA)"]
            VaultB["KMS / HashiCorp Vault (Protected Signing Key)"]
            GatewayB --- VaultB
        end
        AgentB -->|mTLS / Internal DNS Discovery| GatewayB
    end

    subgraph PatternC["Pattern C: Dedicated Secure Node Pool"]
        subgraph GeneralPool["Standard Workload Nodes"]
            AgentC["Agent Container"]
        end
        subgraph SecurePool["Tainted Secure Node Pool"]
            RunnerC["Hardware Virtualization Sandbox (Kata / MicroVM)"]
            CtrlC["AbloEx Execution Controller"]
            CtrlC --> RunnerC
        end
        AgentC -->|Cross-Node Remote Invocation| CtrlC
    end
```

### 7.1 Topology Comparison Matrix

| Evaluation Dimension | Pattern A: Same-Pod Sidecar | Pattern B: Central Gateway Service (Recommended) | Pattern C: Dedicated Secure Node Pool |
| :--- | :--- | :--- | :--- |
| **Isolation Level** | Moderate (Shared Pod network and IPC namespace) | **High** (Pod-level network, process, and namespace boundary) | **Maximum** (Physical hypervisor and hardware-isolated kernel) |
| **Signing Key Surface** | Multiplies across all worker pod replicas | **Centralized & Protected** (Keys confined to restricted namespace) | **Hardware Anchored** (Keys bound to TEE / HSM modules) |
| **Network Latency** | Extremely Low (< 0.5ms via loopback or UDS) | Low (2ms ~ 5ms internal cluster hop via mTLS) | Moderate (5ms ~ 15ms including VM cold boot) |
| **Resource Overhead** | High (Sidecar count scales linearly with agent pods) | **Minimal** (Shared elastic Deployment with HPA) | High (Requires dedicated physical node pools) |
| **Lifecycle Coupling** | Coupled (Sidecar updates trigger rolling pod restarts) | **Fully Decoupled** (Control plane upgrades zero-impact to agents) | **Fully Decoupled** (Compute separated from control plane) |
| **Multi-Language Support** | Good (Interception via localhost REST endpoints) | **Excellent** (Standard HTTP REST API, gRPC, and MCP) | **Excellent** (Standard control plane scheduling interfaces) |

### 7.2 Production Recommendations

1. **Enterprise Microservices & Multi-Agent Collaboration**:
   - **Pattern B (Central Gateway Service)** is recommended.
   - Business agents access the gateway over mTLS without managing local storage or keys. Security officers can push policy snapshot updates without interrupting running agents.
2. **Untrusted Code Execution (Devin / AutoDev Code Interpreters)**:
   - Combine with **Pattern C (Dedicated Secure Node Pool)**.
   - Route arbitrary Bash and Python code execution to tainted worker nodes running Kata Containers or gVisor (runsc) to prevent container escape and lateral network scanning.

---

## 8. Security Boundaries and Non-Goals

To maintain objective threat modeling, AbloEx establishes clear security boundaries:

1. **Same-Process Trust Assumptions**:
   - When using the Python SDK in a single-process application, the host process is assumed to be trusted. If malicious code achieves arbitrary memory manipulation within the host, it can bypass in-process wrappers. High-assurance environments must run agents in isolated containers behind an independent gateway.
2. **Backend Credential Isolation**:
   - Downstream enterprise resources (databases, third-party payment providers) must be configured to accept requests exclusively from the AbloEx gateway. Agents must not retain direct credentials to downstream systems.
3. **Defense-in-Depth for Content Inspection**:
   - Local rule guards and remote services (e.g., Google Model Armor) provide probabilistic safety filtering. Complete security relies on the combination of strict identity boundaries, immutable budgets, and mandatory human authorization.
4. **Administrative Audit Protections**:
   - The cryptographic hash chain guarantees tamper-evidence against application-level attacks. Defending against cloud infrastructure administrators with root storage access requires exporting signed checkpoints to external WORM audit archives.
