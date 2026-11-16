# Examples

[English](README.md) | [Simplified Chinese](README_cn.md)

Run from the repository root using the virtual environment's Python. Examples are outside the framework package and are not included in its wheel.

| Example | Demonstrates | Command |
| --- | --- | --- |
| [E-commerce refunds](business/README.md) | Employees, delegated agents and independent approval | `python -m demos.business --config config/enterprise.toml --interactive` |
| [Security pipeline](security_pipeline/README.md) | Content checks, field filtering, policy updates and alerts | `python -m demos.security_pipeline` |
| [Fictional wallet attack](security_attack/README.md) | Unrestricted vs governed tool calls | `python -m demos.security_attack --auto` |
| [HTTP gateway](http_gateway/README.md) | Authenticated calls from independent clients | Configure tokens, then `python -m demos.http_gateway` |

Business and default pipeline/wallet examples use simulated effects with no model or payment-provider connection. HTTP requires the `http` extra. OTel console export requires `otel`. Real model calls in the wallet example are an explicit optional configuration and are not covered by offline validation.
