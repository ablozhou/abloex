<p align="center">
  <img src="docs/imgs/abloex-text.png" alt="AbloEx" width="240">
</p>

<p align="center">
  <strong>AbloEx: Distributed Multi-Agent Zero-Trust Security Framework</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License"></a>
  <a href="README_CN.md"><img src="https://img.shields.io/badge/Language-Simplified%20Chinese-blue.svg" alt="Simplified Chinese Readme"></a>
  <a href="docs/whitepaper.md"><img src="https://img.shields.io/badge/Whitepaper-Security%20Value-brightgreen.svg" alt="Whitepaper"></a>
  <a href="docs/technical_architecture.md"><img src="https://img.shields.io/badge/Architecture-Specification-orange.svg" alt="Architecture"></a>
  <a href="docs/user_guide.md"><img src="https://img.shields.io/badge/User%20Guide-Quickstart-purple.svg" alt="User Guide"></a>
  <a href="docs/configuration.md"><img src="https://img.shields.io/badge/Config-TOML%20Policy-teal.svg" alt="Configuration"></a>
</p>

---
<h1 align="center"> This repository has change name to Airlock. <br/> Please refer to <a href="https://github.com/ablozhou/airlok"> Airlock </a> for the newer version. </h1>

AbloEx solves the fundamental security, delegation, and governance bottlenecks when multi-agent applications operate in enterprise production environments and mission-critical workflows (such as automated treasury disbursements, infrastructure management, and governed data pipelines). It physically decouples large language model (LLM) task planning from deterministic security authorization, ensuring that every tool invocation is bounded by mathematically proven permissions, unbypassable budget ceilings, spoof-proof human-in-the-loop approvals, and single-use cryptographic permits.

The current implementation is a reference architecture. Supports Python native SDK, HTTP REST Gateway, Model Context Protocol (MCP), LangGraph, and Google ADK.

---

## Why Enterprises Need AbloEx: Production Multi-Agent Pain Points

Mainstream multi-agent frameworks (such as LangGraph, AutoGen, and CrewAI) excel at prompt orchestration and autonomous task decomposition, but lack an authoritative, zero-trust security control plane. When enterprises connect autonomous agents to core backends, they face severe operational and financial vulnerabilities:

1. **The Confused Deputy & Lateral Movement**
   - **The Vulnerability**: Attackers manipulate internal developer or support agents via indirect prompt injection (embedded in tickets, emails, or web content). The compromised agent weaponizes its broad corporate tools to pivot across internal network firewalls and harvest privileged credentials (as demonstrated in the historic October 2026 Binance $6B hot-wallet heist).
   - **AbloEx Defense**: Cryptographic principal binding with immutable project scopes. An agent in `office-dev` proposing actions against `core-settlement` is rejected immediately at the kernel level with `POLICY_DENIED`, blocking lateral traversal at the root.
2. **Smurfing and Salami Slicing Attacks**
   - **The Vulnerability**: Traditional guardrails only enforce single-transaction thresholds (e.g., "require human review if amount > $1,000"). A compromised agent circumvents this by splitting a $10M drain into 5,000 automated micro-withdrawals of $1,999 each, emptying reserves in minutes without ever triggering single-action human review.
   - **AbloEx Defense**: **Ancestral Cumulative Budget Locks (`max_units` and `max_calls`)**. Budget quotas govern the entire lifecycle of a task delegation tree. All child agent expenditures are charged atomically against ancestral ceilings; exceeding the cumulative quota triggers an immediate `BUDGET_EXCEEDED` block.
3. **Concurrency Race Conditions (TOCTOU)**
   - **The Vulnerability**: Asynchronous LLM agents fire hundreds of parallel tool requests in milliseconds. Naive database checks ("query total -> check ceiling -> insert") suffer from time-of-check to time-of-use (TOCTOU) race conditions, allowing concurrent calls to slip through before balances update.
   - **AbloEx Defense**: In-transaction row-level serialization. Kernel dispatches execute within isolated database transactions, locking and updating ancestral budgets atomically before external side effects occur.
4. **Approval Spoofing and Self-Approval**
   - **The Vulnerability**: Agents are coerced through prompt injection into faking approval webhook callbacks, or agents with broad roles self-approve their own high-risk actions.
   - **AbloEx Defense**: Kernel-level **Anti-Self-Approval**. Non-human agent principals are physically prohibited from reviewing actions (`REVIEWER_REQUIRED`), ensuring separation of duties by mandating independent human sign-off in an authenticated console.
5. **Permit Replay and Double-Spending**
   - **The Vulnerability**: Network timeouts or intercepted authorization tokens are replayed, resulting in duplicate fund disbursements or unintended duplicate operations on downstream APIs.
   - **AbloEx Defense**: **Single-Use Signed Ed25519 Permits**. The state machine atomically transitions to `DISPATCHED` before calling external tools. Reusing an already-consumed permit triggers an instant `PERMIT_REPLAY` interception and security alert.
6. **The Compliance Black Box**
   - **The Vulnerability**: Standard application logs (JSONL/text) can be tampered with or silently truncated by privileged administrators, failing SOX, SOC2, and financial regulatory audit mandates.
   - **AbloEx Defense**: **In-Transaction Hash-Chained Audit Trail** and external Ed25519 signed checkpoint anchoring (WORM storage), providing non-repudiable mathematical proof of historical execution integrity.
7. **Execution Environment Escape and Host Jailbreak (Sandbox Jailbreak & Host Compromise)**
   - **The Vulnerability**: When agents execute dynamic code (Python, Bash, Node, SQL data pipelines), prompt injection exploits coerce the agent into spawning malicious system calls, performing internal network port scanning, reading host credentials (`/etc/passwd`, cloud metadata services `169.254.169.254`, K8s ServiceAccount tokens), or escaping privileged Docker containers to compromise the underlying host and enterprise infrastructure.
   - **AbloEx Defense**: **Dual-Track Ephemeral Sandboxing & MicroVM Hardware Isolation**. Dynamic untrusted code execution is physically decoupled from the host runtime: `DockerRunner` enforces physical network disconnection (`network_disabled=True`), strict zero-bind-mount policies (no host directories, no Docker socket), immutable SHA-256 base image pinning, and cgroups resource ceilings with millisecond-level teardown; `MicroVMRunner` (Kata Containers / gVisor) provides an independent guest kernel to terminate syscall escape attempts, guarded by cryptographic `RuntimeQualification` token attestation to eliminate host jailbreak and side-channel leakage.

> For the full analysis of how AbloEx deterministically severs prompt injection from tool invocation, see the [Security Value & Framework Comparison Whitepaper](docs/whitepaper.md).

---

## Core Value Propositions and Architectural Pillars

| Architectural Pillar | Technical Implementation | Business & Security Value |
| :--- | :--- | :--- |
| **Physical Planning/Auth Decoupling** | Models propose action arguments; the kernel deterministically validates policy, budgets, and approval | Eliminates unauthorized tool execution caused by model hallucinations or prompt injection |
| **Monotonic Delegation Attenuation** | $\text{Perm}(Child) \subseteq \text{Perm}(Parent)$; permissions and budgets can only shrink | Guarantees that sub-agents can never expand privileges beyond their parent sponsor |
| **RBAC + Full 4-Tuple ABAC** | Combines scoped role bindings with subject/resource/arg/environment attributes; pluggable **Google CEL, AWS Cedar, and Microsoft Regorus (OPA)** | Enables fine-grained, context-aware policy decisions using any of the three major cloud rule languages |
| **Ancestral Cumulative Budget Locks** | Shared lifecycle quotas (`max_units` and `max_calls`) atomically charged across all ancestors | Eliminates micro-transaction Smurfing/Salami-slicing attacks and concurrency race conditions |
| **Kernel-Level Anti-Self-Approval** | Hardcoded kernel refusal of agent principals calling review endpoints; mandates separate approval groups | Enforces true human-in-the-loop separation of duties; prevents agents from self-authorizing |
| **Single-Use Cryptographic Permits** | Ed25519-signed short-lived permits bound to irreversible state machine transitions | Prevents replay attacks, credential theft reuse, and double-spending on downstream APIs |
| **Tamper-Proof Audit Chaining** | In-transaction SHA-256 hash chaining of every state change with external signed checkpoints | Delivers mathematically verifiable, non-repudiable audit logs required by regulatory compliance |
| **Ephemeral Sandboxes & MicroVM Isolation** | `DockerRunner` (air-gapped, zero-mount, digest-pinned) and `MicroVMRunner` (guest kernel, qualification token) | Eliminates code execution escapes, host privilege escalations, and reverse exfiltration channels |
| **Recursive Secret Redaction** | `safe_result` sanitizes payloads before leaving execution sandboxes, wiping keys to `[REDACTED]` | Prevents accidental leakage of private keys or credentials through debug logs or tool errors |
| **Universal Multi-Framework Adapters** | Transparent support for Python SDK, REST HTTP Gateway, MCP, LangGraph, and Google ADK | Implements a centralized zero-trust control plane without requiring rewrites of existing agent code |

---

## Framework Compatibility & Non-Invasive Integration

Enterprises typically run established agent pipelines across diverse ecosystems. AbloEx implements **control plane decoupling and protocol transparency** for zero-friction, non-invasive deployment:

### 1. Traditional Multi-Agent Workflow: Business & Data Planes Conflated (No Control Plane)

In traditional multi-agent pipelines without AbloEx, agents handle cognitive planning while directly holding production credentials to read and write backend systems. Business logic and execution data planes are conflated; a single prompt injection compromises the entire enterprise:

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

### 2. AbloEx Governed Architecture: Layered Separation of Agents and Governance

With AbloEx, the architecture is strictly separated into three vertical tiers, physically decoupling the **Enterprise Agent System** from the **Independent Governance & Control System**:

```mermaid
flowchart TB
    %% Layer 1: Enterprise Agent Business System
    subgraph Layer1["Layer 1: Enterprise Agent Business System (Planning Only · Zero Production Secrets)"]
        direction LR
        User(["Business User"]) -->|"Request"| Agent("Multi-Agent Orchestration & LLM Planning<br/>(LangGraph / ADK / MCP / Custom)")
        Agent -->|"Response"| User
    end

    %% Layer 2: AbloEx Zero-Trust Governance & Control Plane
    subgraph Layer2["Layer 2: AbloEx Zero-Trust Governance & Control Plane (Authoritative & Unbypassable)"]
        direction LR
        Auth["1. Identity & Scope Admission<br/>RBAC + ABAC (CEL/Cedar/Rego)<br/>Monotonic Grant · Ancestral Budget Lock"]
        Human(["2. Independent Human Review<br/>(Anti-Self-Approval HITL)"])
        Permit["3. Single-Use Ed25519 Permit<br/>& In-Transaction Merkle Audit"]

        Auth ==>|"High-risk suspension"| Human
        Human ==>|"Sign-off"| Permit
        Auth ==>|"Standard allow"| Permit
    end

    %% Layer 3: Governed Execution Sandboxes & Production Infrastructure
    subgraph Layer3["Layer 3: Governed Execution Sandboxes & Infrastructure (Isolated Secrets & Audit Store)"]
        direction LR
        Conn[["Governed Connector<br/>(Secret-Injected APIs)"]] -->|"Controlled call"| Prod[("Enterprise Production Systems")]
        Sbox[["Isolation Sandbox<br/>(Docker / MicroVM)"]]
        SIEM(["SIEM Logs &<br/>WORM Audit Store"])
    end

    %% Cross-Layer Dataflow
    Agent -.->|"1. Intercept ActionSpec"| Auth
    Permit ==>|"2a. API / DB calls"| Conn
    Permit ==>|"2b. Code / scripts"| Sbox
    Permit -.->|"3. Structured logs & hash chain"| SIEM
    Layer3 -.->|"4. Recursively Redacted Safe Result"| Agent

    style Layer1 fill:none,stroke:#2563eb,stroke-width:2px,stroke-dasharray: 5 5;
    style Layer2 fill:none,stroke:#16a34a,stroke-width:2px;
    style Layer3 fill:none,stroke:#ea580c,stroke-width:2px,stroke-dasharray: 5 5;
```

> For the detailed entity-level interaction diagram and seven-stage lifecycle interception flow, see [Technical Architecture & Security Specification](docs/technical_architecture.md#11-multi-agent-lifecycle--physical-three-plane-separation-architecture).

1. **Anthropic MCP Transparent Provider**: Runs as a standard Model Context Protocol (MCP) tool server. Agents discover tools natively while calls are redirected through kernel access controls with zero application rewrites.
2. **HTTP REST Boundary Gateway**: Exposes Bearer-authenticated endpoints for non-Python agents. Agent environments retain **zero production API keys, connection strings, or signing secrets**.
3. **Orchestration Extensions**: Turnkey nodes for LangGraph state machine suspension/resume and Google ADK / Model Armor prompt scanning and data redaction.
4. **Seven-Stage Lifecycle Interception**:
   - `Task Admission`: Authenticated `Principal` binding prevents unauthorized cross-project lateral movement.
   - `Downward Delegation`: Monotonic attenuation guarantees child permissions and budgets never expand.
   - `Proposal Validation`: Structured schema validation and optimistic concurrency version locking prevent in-flight tampering.
   - `Quota Reservation`: Atomic row-level database transactions lock and aggregate all-ancestor budgets, defeating smurfing.
   - `Human-in-the-Loop`: Kernel-enforced anti-self-approval physically blocks agents from approving actions.
   - `Controlled Execution`: Single-use Ed25519 permits with pre-dispatch state transitions eliminate replay and double spending.
   - `Tamper-Proof Audit`: Full-lifecycle SHA-256 Merkle chain hash records ensure forensic non-repudiation.

> For the detailed execution timeline and microscopic lifecycle state transitions, see [Whitepaper Section 3: Seven-Stage Microscopic Lifecycle Intervention](docs/whitepaper.md#3-seven-stage-microscopic-lifecycle-intervention).

---

## Systemic Comparison: Existing Security Paradigms vs AbloEx Unique Value

| Dimension | 1. Prompt Filters & Guardrails (Llama Guard / NeMo) | 2. API Gateways & IAM (Kong / AWS IAM / OAuth2) | 3. Framework HITL (LangGraph Interruption) | 4. Virtual Sandboxes (Docker / gVisor / E2B) | **5. AbloEx Governance Kernel** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Defense Nature** | Probabilistic text classifier | Static roles & long-lived tokens | In-process script logic | OS/syscall & network/fs isolation | **Deterministic authorization & state machine admission** |
| **Jailbreak Immunity** | Vulnerable to adversarial encoding & roleplay | Ignores natural language; allows execution if token valid | Bypassed if agent modifies memory state | Isolates OS calls; does not inspect business logic | **Immune by design**: Unapproved tool execution is physically impossible without kernel permit |
| **Delegation Quotas** | Stateless; no delegation concept | Single-account rate limits; no subtree aggregation | Manual script counting; race condition prone | CPU/memory/disk limits only; no business unit locks | **All-Ancestor Atomic Quota Lock**: Subtree aggregation and row-level locks prevent smurfing |
| **Human-in-the-Loop** | Text blocking only; no async review flows | No native approval suspension state machines | Soft-coded in-process; vulnerable to agent self-approval | No business review mechanism | **Kernel-Enforced Anti-Self-Approval**: Hard-blocks non-human identities from approval APIs |
| **Credential Lifecycle** | N/A | Static long-lived API keys & tokens | Stored in agent memory or env vars | Injected into container env vars; readable by agent | **Zero Credential Exposure + Single-Use Permits**: No production secrets in agent memory |
| **Audit Trails** | Plaintext logs; tamper-vulnerable | URL/HTTP status codes only; no decision lineage | Unstructured application logs | Container stdout logs | **SHA-256 Merkle Chain**: Cryptographically tamper-evident lifecycle audit trail |

> For an exhaustive architectural analysis contrasting AbloEx against legacy Guardrails, API Gateways, in-process HITL, and system sandboxes, see [Whitepaper Section 4: Comparison with Existing Security Paradigms](docs/whitepaper.md#4-comparison-with-existing-security-paradigms).

---

## Structured Security Logging & Tamper-Proof Audit Chaining

AbloEx delivers end-to-end security auditability and observability engineered for enterprise compliance (SOC 2 Type II, SOX, ISO 27001):

1. **Structured Single-Line JSON Logging (SIEM-Native)**:
   - Formats log entries with authenticated four-tuple principals, task contexts, security event types, and metadata recursively sanitized via `safe_result`, wiping private keys to `[REDACTED]`.
   - Native integration with enterprise SOC and log analytics platforms (Splunk, Datadog, Elasticsearch, OpenTelemetry).
2. **In-Transaction SHA-256 Merkle Hash Chaining**:
   - Task creation, delegation, tool proposals, budget reservations, human review approvals, permit dispatch, and execution results are linked by SHA-256 digests in exclusive database transactions.
   - Any historical tampering, deletion, or reordering invalidates the cryptographic chain and triggers `AUDIT_CHAIN_INVALID`.
3. **External Cryptographic Checkpoint Anchoring (WORM Non-Repudiation)**:
   - Issues Ed25519-signed checkpoint tokens (`create_checkpoint`) capturing the exact audit state for storage in external write-once-read-many (WORM) storage.
   - Even privileged database administrators (DBAs / Root) cannot tamper with audit logs undetected; compliance auditors verify chain integrity offline via `verify_checkpoint()`.
4. **Transactional Outbox Engine (At-Least-Once Delivery)**:
   - Employs a transactional outbox model with distributed lease locking to ensure reliable, at-least-once streaming of audit events to central SIEMs despite network interruptions.

---

## Runnable Demos and Walkthrough Scenarios

The repository includes four self-contained, end-to-end runnable demonstration packages:

```text
demos/
├── security_attack/    # Binance 10,000 BTC heist reproduction & zero-trust lateral defense
├── security_pipeline/  # Enterprise security pipeline (Model Armor, PII scrubbing, OTel)
├── business/           # Multi-agent e-commerce refund workflow (delegation, HITL, idempotency)
└── http_gateway/       # HTTP REST governance gateway & automated test client
```

### 1. Binance 10,000 BTC Attack & Defense Simulation (Recommended)
Simulates the 2026 Binance $6B heist: comparing naive agent compromise vs. AbloEx zero-trust defense:
```bash
# Default interactive step-by-step confirmation (manually reject 10,000 BTC drain in Stage 7)
python -m demos.security_attack

# Fully automated non-interactive execution
python -m demos.security_attack --auto

# Compare against naive vulnerable setup (keys exfiltrated, 10,000 BTC drained)
python -m demos.security_attack --mode naive
```

### 2. Enterprise Security Pipeline
Demonstrates input injection filtering, safe field disclosure, external exfiltration blocking, and signed audit checkpoints:
```bash
python -m demos.security_pipeline
```

### 3. Multi-Agent E-Commerce Refund Workflow
Demonstrates multi-agent delegation: customer service reads order, subordinate requests refund, independent human reviews, and execution proceeds idempotently:
```bash
python -m demos.business --interactive
```

### 4. HTTP Remote Security Gateway & Test Client
Provides an authenticated REST API control plane for non-Python agents (Go, Rust, Node.js):
```bash
# Start the HTTP governance gateway
python -m demos.http_gateway

# In a separate terminal, run the automated test client flow
python -m demos.http_gateway --client
```

---

## Quickstart

Requires Python 3.11+. Run from the repository root:

### Windows PowerShell

```powershell
# 1. Create and activate virtual environment
python -m venv .venv

# 2. Install base package
.\.venv\Scripts\python.exe -m pip install -e .

# 3. Verify environment and policy rules
.\.venv\Scripts\python.exe -m abloex doctor
.\.venv\Scripts\python.exe -m abloex policy validate config/enterprise.toml

# 4. Run the security attack simulation
.\.venv\Scripts\python.exe -m demos.security_attack --auto
```

### Linux / macOS

```bash
# 1. Create and activate virtual environment
python3 -m venv .venv

# 2. Install base package
./.venv/bin/python -m pip install -e .

# 3. Verify environment and policy rules
./.venv/bin/python -m abloex doctor
./.venv/bin/python -m abloex policy validate config/enterprise.toml

# 4. Run the security attack simulation
./.venv/bin/python -m demos.security_attack --auto
```

### Optional Extras Installation

Install framework integrations as needed:
```bash
# Install all optional dependencies (HTTP, OpenTelemetry, JWT, PostgreSQL, Google ADK, LangGraph, MCP)
pip install -e '.[http,otel,identity,postgres,adk,langgraph,mcp]'
```

---

## Documentation Navigation

| Document | Primary Focus & Value |
| :--- | :--- |
| **[Security Value Whitepaper](docs/whitepaper.md)** | Architectural philosophy (deterministic kernel vs probabilistic defense), 7-stage microscopic interventions, and in-depth matrix against legacy solutions |
| **[User Guide](docs/user_guide.md)** | Step-by-step setup, core concepts (Principal, Grant, Permit), personal/enterprise mode, and error troubleshooting |
| **[Technical Architecture & Security Specification](docs/technical_architecture.md)** | Zero-trust state machine, monotonic attenuation contracts, five-tier privilege hierarchy, and Kubernetes topologies |
| **[Configuration Reference](docs/configuration.md)** | Standard TOML policy authoring (with native `#` comments), entity dictionaries (Domain / Project / Role / Policy) |
| **[Ecosystem Integrations & Observability](docs/security_integrations.md)** | Google ADK / LangGraph / MCP adapters, Model Armor content safety, JWT/OIDC authentication, and OpenTelemetry |
| **[Attack & Defense Simulation Walkthrough](docs/security_attack_demo.md)** | Technical replay of the 2026 $6B Binance heist, confused deputy exploitation, and AbloEx mitigation |

---

## License & Attribution

Licensed under [Apache-2.0](LICENSE). Copyright and attribution notices are documented in [NOTICE](NOTICE).
