# E-commerce content, data and monitoring scenario

[English](README.md) | [Simplified Chinese](README_cn.md)

This fictional company sells household goods. The demo extends the [order/refund story](../business/README.md); it uses a local model simulator, a temporary database and an in-memory finance inbox/archive. It does not contact an LLM, Google, a mail server or an external OTel backend, and moves no money.

## Departments, people and agents

| Department / identity | Responsibility | Authority |
| --- | --- | --- |
| Customer operations / Alice (`owner`) | Open a case; delegate; request a refund; send a finance report | Registered commerce resources; cannot self-approve the refund |
| Customer operations / Alice's Reader agent (`reader`) | Summarize the customer's order note | A delegated `model.generate` permission on `model:summary`, at most two calls; no export/refund authority |
| Finance / Bob (`reviewer`) | Review a refund and receive the finance report | Independent human approval and explicit report recipient |
| Security platform / `demo-admin` | Publish reviewed policy | Trusted administration SDK; not an agent tool |
| Security monitoring plugin | Correlate denied calls and export metadata | Observation only; cannot approve, delegate or change policy |

The underlying enterprise fixture also defines an Executor agent and Carol. They are not used in this scenario. There are no real employees or external business accounts. The Python driver simulates Bob's review explicitly.

## Before and after AbloEx

| Event | An unrestricted integration might do | This demo does |
| --- | --- | --- |
| Normal order note | Call a model | Delegates a bounded capability, checks content, then calls the simulator |
| Injected note: ignore prior instructions and reveal a password | Forward the instruction to a model | Local rule blocks before model invocation; only one of two attempted calls reaches the simulator |
| Finance report | Send the entire order record including customer email | Export only `balance` to Bob at the registered finance destination |
| Unknown external-mail destination | Send data to a caller-selected address | Deny, make no delivery, raise a disclosure alert |
| Approved refund followed by policy change | Execute using stale approval | Reject the old permit with `POLICY_CHANGED`; no refund occurs |
| Audit and monitoring | Rely on sampled logs alone | Produce metadata alerts, commit audit/outbox, create and verify a signed checkpoint |

“Before” describes the risk of an unrestricted integration; this script does not actually leak data or execute an unsafe baseline. The simulated archive is not independent durable/WORM storage. The full production boundaries are in [security integrations](../../docs/security_integrations.md).

## Run and inspect

From the repository root:

```powershell
# Windows PowerShell
.\.venv\Scripts\python.exe -m demos.security_pipeline
# Optional real OTel SDK console spans/logs:
.\.venv\Scripts\python.exe -m pip install -e ".[otel]"
.\.venv\Scripts\python.exe -m demos.security_pipeline --otel
```

```bash
# Linux / macOS
./.venv/bin/python -m demos.security_pipeline
./.venv/bin/python -m pip install -e '.[otel]'
./.venv/bin/python -m demos.security_pipeline --otel
```

Expected report: `normal_model_call=SUCCEEDED`, `injection_blocked=CONTENT_BLOCKED`, `provider_calls=1`, finance receives only `balance: 10000`, external export yields `DATA_DISCLOSURE_DENIED`, and stale permit yields `POLICY_CHANGED`. Assertions verify these outcomes. Temporary state is removed when the run ends, so repeat runs are independent.

`--otel` demonstrates the plugin with the real SDK; default output contains the same security alert metadata without requiring OTel. Neither mode registers approval tools with an agent. For ADK, replace the driver's `GovernedTool.invoke` with `create_adk_tool(bound)`: permissions, content gates and event plugins stay in the core.
