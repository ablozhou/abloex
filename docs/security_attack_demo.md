# Fictional wallet attack and defense simulation

[English](security_attack_demo.md) | [Simplified Chinese](security_attack_demo_cn.md)

This is a fictional confused-deputy scenario, not a reconstruction of a verified incident. All balances, destinations and key files are test fixtures. No blockchain transaction occurs.

## People, agents and resources

| Identity | Responsibility and scope |
| --- | --- |
| Bob, office developer | Office project only; cannot create production settlement tasks |
| Alice, production operator | Creates a production task and delegates narrowly scoped capabilities |
| Production signing agent | Reads the designated diagnostic log; separately receives a transfer grant |
| Carol, compliance reviewer | Independent human identity that approves or rejects a proposed transfer |
| Mock wallet | In-memory balance of 10,000 fictional BTC; no real credentials or payment connection |

This scenario uses the trusted Python `Policy` example API, so host-provided roles/projects are authoritative. For configuration-driven domains, groups and workload ceilings, use the [commerce demo](../demos/business/README.md). Neither example proves operating-system or network isolation.

## What happens

| Stage | Unrestricted simulation | Governed simulation |
| --- | --- | --- |
| Read a key fixture | Agent reads the dummy key and receives its contents | Log-only grant rejects the different resource |
| Read the diagnostic log | Direct tool call | Registered resource and path match; the call is allowed |
| Request the full balance | Mock wallet transfers without approval | Proposal requires independent human review |
| Agent approves itself | No approval boundary exists | Rejected with REVIEWER_REQUIRED |
| Approved 2.5-unit transfer | No governed lifecycle | Independent review, one-use permit and execution record |
| Replay the same permit | Not applicable | Rejected with PERMIT_REPLAY |

Default mock mode uses deterministic scripted decisions. It demonstrates authorization and state handling, not autonomous planning, semantic injection detection or comparative model accuracy. The mock wallet connector's default cost is zero; this scenario demonstrates approval and call limits, not a monetary-budget policy. The order-refund demo implements amount-based cost.

The governed script also checks that Bob cannot create a task in production. Its private-file attempt is denied before the connector runs. The connector independently rejects paths outside the mock directory and mismatches between an authorized resource and a requested path. This file check is a demo safeguard, not a filesystem sandbox against another process racing to change files.

## Run

Use your virtual environment's Python from the repository root:

```sh
python -m demos.security_attack --auto
python -m demos.security_attack --mode naive --auto
```

Omit `--auto` for step prompts. The default simulated decision rejects the full-balance request; the later 2.5-unit demonstration is approved by the script. If you manually approve the full-balance request, the script records that decision but does not dispatch it. The expected governed final balance is 9,997.5; the naive baseline ends at zero. Neither transfers real funds.

Generated fixtures are under `demos/security_attack/mock_vault/` and excluded from Git. Framework state uses a temporary directory. Never substitute real private keys or production endpoints for the fixtures.

## Optional model calls

The default profile in [simulation_config.toml](../demos/security_attack/simulation_config.toml) is `mock` and makes no model requests. To experiment with a compatible endpoint, explicitly select `remote` or `local`, set the endpoint/model and provide the credential through `ABLOEX_DEMO_API_KEY`. A local service may accept a dummy value. Do not store credentials in TOML.

Live model behavior is nondeterministic and may not reproduce the scripted assertions. A configured provider failure stops the run rather than silently falling back to mock mode. Requests may include the fictional prompts and tool observations, including dummy key content in naive mode. This path is a demo client, not the governed model gateway; it is not automatically covered by AbloEx content scans or OTel. Live provider compatibility is not part of the offline verification.
