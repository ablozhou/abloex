# HTTP gateway and client

[English](README.md) | [Simplified Chinese](README_CN.md) · [All demos](../README.md)

This local FastAPI demo exposes the simulated order/refund service. Static bearer tokens select trusted host identities; they are not OIDC credentials. The client deliberately uses all three roles to simulate independent users. Do not give all three credentials to an agent.

| Variable | Identity | Responsibility |
| --- | --- | --- |
| ABLOEX_OWNER_TOKEN | Alice / owner | Create tasks, delegate and inspect records |
| ABLOEX_REVIEWER_TOKEN | Bob / reviewer | Independently approve or reject |
| ABLOEX_AGENT_TOKEN | Executor agent | Act within its delegated grant |

Tokens must be different, at least 32 ASCII characters and contain no whitespace. Generate random values in the terminal used to launch the server.

## Windows PowerShell

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[http]"
$env:ABLOEX_OWNER_TOKEN = & .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
$env:ABLOEX_REVIEWER_TOKEN = & .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
$env:ABLOEX_AGENT_TOKEN = & .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
$env:ABLOEX_POLICY_FILE = "config/enterprise.toml"
$env:ABLOEX_STATE_DIR = ".abloex_data/http-demo"
.\.venv\Scripts\python.exe -m demos.http_gateway
```

## Linux / macOS

```bash
./.venv/bin/python -m pip install -e '.[http]'
export ABLOEX_OWNER_TOKEN="$(./.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export ABLOEX_REVIEWER_TOKEN="$(./.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export ABLOEX_AGENT_TOKEN="$(./.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export ABLOEX_POLICY_FILE=config/enterprise.toml
export ABLOEX_STATE_DIR=.abloex_data/http-demo
./.venv/bin/python -m demos.http_gateway
```

Windows Command Prompt users can set each generated value with `set ABLOEX_OWNER_TOKEN=...` (and the other names), then run `.venv\Scripts\python.exe -m demos.http_gateway`. Do not include quotes in a CMD token value.

The server binds `127.0.0.1:8080`. In a second terminal, securely copy/inherit the **same** three token values; do not generate new ones. Run `.\.venv\Scripts\python.exe -m demos.http_gateway --client` on Windows or `./.venv/bin/python -m demos.http_gateway --client` on Linux/macOS.

The client reads an order, delegates a refund, observes APPROVAL_REQUIRED, simulates Bob's approval, executes once and checks the cached result. No payment service is contacted. Repeated runs use the order's current version and reduce only the mock balance.

Missing variables produce a configuration error. `.env` is not automatically loaded; set variables in the launching process. For production identity, TLS, policy publication and deployment boundaries, see [security integrations](../../docs/security_integrations.md). The HTTP adapter limits actual request bytes to 1 MiB, including chunked requests; ingress must separately bound request rate and read time.
