"""Development gateway; credentials are injected by the operator, never committed."""

import os
import sys
from collections.abc import Mapping

import uvicorn
from abloex.adapters.http import create_app
from demos.business.app import create_demo_service
from abloex.configuration import ConfigurationError
from abloex.models import SecurityError


TOKEN_ROLES = {
    "ABLOEX_OWNER_TOKEN": "owner",
    "ABLOEX_REVIEWER_TOKEN": "reviewer",
    "ABLOEX_AGENT_TOKEN": "executor",
}


class GatewayConfigurationError(ValueError):
    """A user-correctable demo setting; messages never contain credential values."""


def load_tokens(environ: Mapping[str, str]) -> dict[str, str]:
    missing = [name for name in TOKEN_ROLES if not environ.get(name, "").strip()]
    if missing:
        raise GatewayConfigurationError(
            "Missing required environment variables: " + ", ".join(missing)
        )
    tokens = {name: environ[name] for name in TOKEN_ROLES}
    invalid = [
        name
        for name, value in tokens.items()
        if len(value) < 32 or not value.isascii() or any(char.isspace() for char in value)
    ]
    if invalid:
        raise GatewayConfigurationError(
            "Tokens must contain at least 32 ASCII characters without whitespace: "
            + ", ".join(invalid)
        )
    if len(set(tokens.values())) != len(tokens):
        raise GatewayConfigurationError("OWNER, REVIEWER and AGENT tokens must be different")
    return tokens


def app_factory(environ: Mapping[str, str] | None = None):
    environ = os.environ if environ is None else environ
    # Validate before creating state files or binding the server socket.
    tokens = load_tokens(environ)
    try:
        service, people = create_demo_service(
            environ.get("ABLOEX_STATE_DIR") or ".abloex_data",
            policy_path=environ.get("ABLOEX_POLICY_FILE"),
        )
    except (ConfigurationError, SecurityError) as exc:
        raise GatewayConfigurationError(f"Invalid policy configuration: {exc}") from exc
    credentials = {value: people[TOKEN_ROLES[name]] for name, value in tokens.items()}
    return create_app(service, credentials, delegates={"executor": people["executor"]})


def main() -> int:
    try:
        app = app_factory()
    except GatewayConfigurationError as exc:
        print(f"Gateway configuration error: {exc}", file=sys.stderr)
        print(
            "Set the variables in the same terminal before starting the gateway. "
            "See demos/http_gateway/README.md (Windows / macOS / Linux).",
            file=sys.stderr,
        )
        return 2
    uvicorn.run(app, host="127.0.0.1", port=8080)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
