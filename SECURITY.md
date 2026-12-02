# Security policy

[English](SECURITY.md) | [Simplified Chinese](SECURITY_CN.md)

AbloEx in its current repository implementation is a reference architecture. No independent security certification or long-term support commitment is claimed.

For a suspected vulnerability, contact the maintainer privately at **ablozhou [at] gmail [dot] com**. Include the affected version, minimal reproduction using fictional data, expected/observed behavior and deployment assumptions. Do not include real credentials, private keys or customer data. Avoid publishing exploitable details in a public issue before coordinating disclosure. No response-time or bounty commitment is made.

Security boundaries and limitations are documented in [technical architecture](docs/technical_architecture.md). Authorization depends on trusted identity binding and connectors that cannot be bypassed. Plugins run as trusted code. Local hash chains, pattern redaction and a same-process SDK are not substitutes for independent audit retention, complete DLP or process/network isolation.
