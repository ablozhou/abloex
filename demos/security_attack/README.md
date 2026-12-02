# Fictional wallet security demo

[English](README.md) | [Simplified Chinese](README_CN.md) · [All demos](../README.md)

Compare unrestricted mock tool calls with scoped grants, human approval and single-use execution permits. All funds and key files are fictional. This is not a verified incident reconstruction or a sandbox qualification.

From the repository root, using your virtual environment's Python:

```sh
python -m demos.security_attack --auto
python -m demos.security_attack --mode naive --auto
```

Omit --auto for interactive steps. Default mode is local and makes no model requests. Generated fixtures are ignored by Git; execution state is temporary.

See the [complete scenario](../../docs/security_attack_demo.md) for employees, agents, before/after behavior, expected balances, and optional model configuration. Never use real credentials or funds in this example.
