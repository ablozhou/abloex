# E-commerce refunds: a multi-agent security walkthrough

[English](README.md) | [Simplified Chinese](README_CN.md) · [All demos](../README.md) · [Configuration](../../config/enterprise.toml)

This demo answers a business question: **when support staff use several agents to process a refund, how do we enforce the target order, spending limits, qualified human approval and safe retries?**

The fictional company **Northstar Commerce** below maps to the actual implementation. Run with `config/enterprise.toml` to follow this walkthrough. The unconfigured example does not include the complete domain/group/employee directory. Orders and refunds are local simulations, with no payment provider or LLM. Agents make scripted tool calls: this demonstrates authorization and execution control, not autonomous model planning.

## 1. Company, departments and business scope

Northstar wants to automate small support refunds while retaining finance approval.

| Department | Responsibility | Representation in this demo |
| --- | --- | --- |
| Customer support / after-sales operations | Investigate orders, initiate refund requests and assign tasks | Alice, in `operators` |
| Finance | Review target, amount and justification; approve or reject | Bob, in `refund-reviewers` |
| Risk management | Inspect cases and review other categories of work; no automatic refund approval rights | Carol, a reviewer outside the refund approval group |
| Engineering | Experiment with agent applications separately from commerce operations | `research` domain and `lab` project; no engineering employee/tool is registered here |

**Departments are narrative context, not an implemented organization tree.** Configuration expresses authority through users, groups and scoped role bindings. There is no department field or implicit departmental permission. Support, finance and risk can collaborate in the same business domain; domains need not correspond one-to-one to departments.

```text
Northstar Commerce (demo tenant ID: local)
├── commerce: business domain
│   └── demo: after-sales refund project
│       └── order:1001: the only registered simulated order
└── research: engineering domain
    └── lab: experiment project, used to demonstrate scope boundaries
```

The order starts with `balance=10000`, `version=1`, and attributes `environment=demo`, `status=active`, `currency=USD`. Balance means simulated refundable balance, not a bank account. Amounts use the smallest currency unit: 10000 represents USD 100, and the requested 500 refund represents USD 5.

## 2. Employees, roles and authority

| Employee / identity alias | Responsibility | Actual authority | Restrictions |
| --- | --- | --- | --- |
| Alice / `owner` | Support operator and task originator | Uses human workload `cli`; operator in commerce; can create tasks, read, delegate and propose refunds for the configured order | Not a superuser; cannot approve this refund, create an operational task in lab or act on unauthorized orders. Her own refund execution also needs qualified approval |
| Bob / `reviewer` | Finance approver | Uses `review-console`; reviewer in demo and member of refund-reviewers; may inspect and approve/reject refunds | Cannot create business tasks or invoke order read/refund tools. Reading task details is different from permission to invoke a business tool |
| Carol / `other-reviewer` | Risk reviewer | Reviewer in demo; may inspect tasks and review context | Cannot approve this refund because she is outside refund-reviewers. A reviewer role does not authorize every kind of review |

Alice also has viewer in research. Her human cli workload can inspect tasks there but cannot create lab tasks or operate orders there. No lab task is seeded: this is a scope boundary, not another running business workflow.

| Role | Configured actions | Additional requirements |
| --- | --- | --- |
| operator | `tasks.create`, `tasks.delegate`, `orders.read`, `orders.refund` | Role in current scope and workload permission; business actions also require resource policy and task grants |
| reviewer | `tasks.read`, `tasks.review` | Role in scope; refund decisions also require human identity, approval group and separation of duties |
| viewer | `tasks.read` | Task visibility in scope; no order read-tool permission |

Groups and roles are distinct. Alice's operators group is bound to commerce/operator. Bob's refund-reviewers group is bound to demo/reviewer and is also named by the refund policy as the eligible approval group. Carol has a direct demo/reviewer binding without that group membership.

## 3. What each agent does

| Agent | Acts for / workload | Assigned responsibility and grant | Restrictions |
| --- | --- | --- | --- |
| `reader` | Alice / `reader-worker` | Read order:1001 balance/version; at most two calls and zero business units | Only orders.read; no refund, task creation, delegation or approval |
| `executor` | Alice / `agent-worker` | Propose and, after approval, execute a refund on order:1001; one call and 500 units | Only orders.refund; no order read tool, task creation, delegation, approval or other order |

Agents are separate acting identities, not additional employees. Both act for Alice but do not inherit all permissions of her human interface. Workload ceilings separate reading from refunding; a task-specific grant narrows authority further.

`run_demo` is trusted orchestration code, not a third Supervisor Agent. It creates tasks, assigns grants and passes the version from the read result into the refund step. Bob is a human identity, not a Reviewer Agent. Although Executor cannot invoke the read tool, task visibility may let it inspect an authorized task's read result: this demo does not implement field-level data separation between agents.

## 4. Before integration: a hypothetical direct-call design

Suppose an application gives agents shared order-service credentials, lets them invoke read/refund APIs directly, and merely says “ask finance before refunding” in a prompt, without equivalent authorization, approval or idempotency controls:

```text
Alice requests a refund
  → Reader/Executor receive shared business credentials
  → Agents choose call order and arguments from prompt instructions
  → Agents invoke the order API directly
```

In this design the prompt is not enforcement. Reader might invoke the refund API; Executor might change the target or amount; text saying “Bob approved” might be mistaken for approval; retries might duplicate effects; shared credentials obscure which identity acted.

This is not a claim that every application without AbloEx has these defects. Applications can implement equivalent controls correctly themselves. The comparison shows how AbloEx supplies them centrally. The repository does not ship a runnable unsafe payment system; this “before” flow is illustrative.

## 5. After integration: where enforcement happens

```mermaid
sequenceDiagram
    participant A as Alice / trusted host
    participant R as Reader Agent
    participant E as Executor Agent
    participant F as AbloEx
    participant B as Bob / Finance
    participant O as Simulated order connector
    A->>F: Create bounded task, delegate read and refund separately
    R->>F: Propose and execute order:1001 read
    F->>O: Read after authorization
    O-->>F: balance=10000, version=1
    F-->>R: Controlled read result
    A->>E: Orchestrator supplies the read version
    E->>F: Propose refund 500, expected_version=1
    E->>F: Attempt execution
    F-->>E: APPROVAL_REQUIRED; refund connector not called
    B->>F: Approve the record bound to this action
    E->>F: Request execution again
    F->>F: Reauthorize, check approval, consume permit and budgets atomically
    F->>O: Refund with stable operation_id
    O-->>F: balance=9500, version=2
    F-->>E: SUCCEEDED
    E->>F: Retry the same action_id
    F-->>E: Return existing execution; no second refund
```

| Stage | Example call | Framework or connector responsibility |
| --- | --- | --- |
| Establish identity | create_demo_service loads configuration and resolves aliases | Trusted configuration supplies employee/agent identities; arguments cannot select roles. HTTP maps credentials server-side |
| Create task | `service.create_task` | Check Alice's scope, workload and resource authority; root grant has four calls and 500 total units |
| Assign responsibilities | Two `service.delegate` calls | Give Reader read permission and Executor refund permission; child scope, budget, expiry and depth cannot exceed the parent |
| Read order | `service.propose` → `service.execute` | Check Reader's tool/resource, current authority and grant before ReadOrder; return the current business version |
| Propose refund | `service.propose` | Connector validates arguments and determines cost; persist immutable action digest binding amount, resource, version and identity; create pending approval |
| Try before approval | `service.execute` | Return APPROVAL_REQUIRED before calling the refund connector; balance unchanged |
| Human decision | `service.decide_approval` | Verify Bob's human identity, scoped role, all required groups, separation of duties, approval record version and validity |
| Execute refund | execute internally calls prepare/dispatch | Recheck current actor/ancestor authority, task/grant status and approval/policy binding; consume a signed one-use permit and charge every ancestor budget |
| Apply business effect | `RefundOrder.execute` | Address the trusted tenant/project/resource; check live version and balance; use stable operation_id for business idempotency |
| Retry and trace | execute again; `service.audit` | Return the existing execution; persist state-transition events linking task, grants, approval and execution |

**Three ceilings apply together:** policy allows at most 1000 per refund, this task has only 500 total units, and Executor's child grant also has 500. This task can therefore execute at most 500. A higher policy ceiling never expands its grants. The root call budget is shared by descendants, not copied independently to each agent.

Policy decides eligibility, service methods enforce it, and the connector validates the final business effect. A stale order version produces a known no-effect connector failure; a permit signature cannot solve that business concurrency problem. Frozen status currently comes from configuration metadata, not the simulated order table. A real connector must also enforce live business status.

## 6. Before/after examples

“Before” here means the hypothetical design without equivalent controls in section 4.

| Situation | Before: possible behavior | After: implemented behavior | Evidence |
| --- | --- | --- | --- |
| Executor refunds before finance approval | Prompt instruction may be ignored | APPROVAL_REQUIRED; no refund connector call | Main demo |
| Client retries after approval | Refund may be sent twice | Same execution returned; simulated business connector also has idempotency | Main demo |
| Reader attempts a refund | Shared credential may permit writes | Workload has no orders.refund permission; denied | Configuration tests |
| Carol claims reviewer status | A generic role check may permit approval | Missing required group; REVIEWER_REQUIRED | Configuration tests |
| Target another order or lab project | Shared credentials may cover more resources | Exact resource/project/role/workload constraints deny | Configuration tests |
| Refund exceeds 1000 | No shared limit may be enforced | Per-action policy denies; amounts above 500 but within 1000 still cannot exceed the task/grant 500 budget at dispatch | Configuration and core budget tests |
| Configured order becomes frozen | Business prohibition might be missed | After loading the new snapshot, block-frozen explicitly denies despite allow rules | Configuration tests |
| Alice loses authority while a grant survives | Old task might continue | Current actor and ancestor authority are rechecked after snapshot activation | Configuration tests |
| Someone updates the order after approval | Refund may use stale state | Connector rejects conflicting expected_version without refunding | Core tests |
| Human rejects approval | Only a UI message might change | No refund; demo reports REJECTED | Interactive demo, choose n |

The main demo automatically exercises collaboration, approval gating, approved execution and idempotent retry. Other cases are verified by tests, not all performed in one successful run. See [configuration tests](../../tests/test_configuration.py) and [core tests](../../tests/test_core.py).

## 7. Run and interpret the output

After installation, run from the repository root. Windows PowerShell:

```powershell
.\.venv\Scripts\python.exe -m abloex policy validate config/enterprise.toml
.\.venv\Scripts\python.exe -m demos.business --config config/enterprise.toml --state-dir .abloex_data/shop-demo --interactive
```

macOS/Linux:

```bash
./.venv/bin/python -m abloex policy validate config/enterprise.toml
./.venv/bin/python -m demos.business --config config/enterprise.toml --state-dir .abloex_data/shop-demo --interactive
```

Inspect the action and digest, then enter y to simulate Bob approving, or n to reject. **One local operator plays several identities in this CLI; it is not a separate finance login system.** Without --interactive the program simulates Bob's approval automatically. Independent human approval requires an authenticated reviewer interface.

For an approved run using a fresh state directory:

| Output field | Expected value | Meaning |
| --- | --- | --- |
| mode | simulated-business-service | Local simulated business |
| approval_mode | interactive | Terminal interaction supplied the decision |
| blocked_before_approval | APPROVAL_REQUIRED | First execution blocked before any refund |
| read_result.result | balance=10000, version=1 | Initial order state |
| refund_result | status=SUCCEEDED; refunded=500, balance=9500, version=2 | One completed refund |
| audit_events | 13 | Current successful flow's state-transition events, not a claim that every denied attempt is logged |

The code compares both execution responses internally; it does not print a second balance. There are not two 500-unit refunds. Re-running the entire command creates a new task and a new refund. Configured runs reuse the order, so select a new state directory for a fresh balance. A rejected run reports refund_result.status=REJECTED; successful-run balance/event expectations do not apply.

Explore the permission checks with your virtual environment's Python:

```sh
python -m abloex policy explain config/enterprise.toml --request config/refund-request.toml
python -m unittest tests.test_configuration -v
python -m unittest tests.test_core.CoreTests.test_resource_version_conflict_has_no_effect tests.test_core.CoreTests.test_shared_business_unit_budget -v
```

Explain should return REQUIRE_APPROVAL and refund-reviewers. It is offline policy preview without stored grant budgets, an actual connector or existing approval; it cannot replace execution-time checks.

## 8. How the other demos differ

| Entry point | Demonstrates | Difference from this story |
| --- | --- | --- |
| business + enterprise.toml | Two agents, scoped roles/groups and independent approval eligibility | Main walkthrough; refund 500 |
| business + personal.toml | Same permission model for an individual | Human identities belong to Alice; self-review explicitly enabled; agents still cannot approve |
| business without --config | Minimal Python Policy/Rule SDK flow | No complete directory, Carol or cross-domain roles; a new project each run |
| http_gateway + http_client | HTTP authentication, approval and retry | Owner reads directly; only Executor is delegated; refund 100 and root budget two calls/100. Client holds all three credentials to simulate review; this is not the full two-agent flow |

See [HTTP setup](../http_gateway/README.md). The demo gateway registers only executor as a delegation target and exposes no Carol or Reader token. Use the SDK/configuration tests to explore those identities.

## 9. Adapting the example to real business

Keep the task/delegation/action/approval/execution sequence. Replace [simulated connectors](connectors.py) with your order API implementation and local identity selection with authenticated identity mapping. Finance approval must come from Bob's own authenticated session, not an agent or demonstration script holding his token.

Agents should access only the controlled entry point, without retaining broad direct order-service credentials. This CLI puts trusted host, framework, identities and simulated business in one process. It verifies logical controls, not an independent boundary against malicious same-process code. Docker/kind are not involved in this refund workflow.

Configuration changes take effect only after validation and activation of a new startup snapshot; there is no automatic reload. Revocation prevents later dispatch, not reversal of completed refunds. Uncertain external outcomes require reconciliation instead of blind retries.

Implementation: [orchestration and identities](app.py) · [business connectors](connectors.py) · [enterprise configuration](../../config/enterprise.toml) · [framework lifecycle](../../src/abloex/service.py) · [configured authorization](../../src/abloex/configuration.py).
