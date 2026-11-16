import argparse
import json
import shutil
import sys


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="abloex", description="Multi-agent authorization and controlled execution"
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("doctor", help="Report optional dependencies and runner availability")
    policy = sub.add_parser(
        "policy", help="Validate or explain trusted TOML/JSON policy configuration"
    )
    commands = policy.add_subparsers(dest="operation", required=True)
    commands.add_parser("schema", help="Print the configuration JSON schema")
    commands.add_parser("validate", help="Validate configuration and references").add_argument(
        "config"
    )
    explain = commands.add_parser(
        "explain", help="Offline preview only; does not grant execution authority"
    )
    explain.add_argument("config")
    explain.add_argument("--request", required=True)
    args = parser.parse_args(argv)
    if args.command == "policy":
        from .configuration import (
            Configuration,
            ConfiguredPolicy,
            ConfigurationError,
            Model,
            Name,
            Count,
            read_config,
        )
        from .models import SecurityError
        from pydantic import Field, ValidationError

        class Request(Model):
            identity: Name
            project_id: Name
            tool: Name
            resource: Name
            arguments: dict = Field(default_factory=dict)
            units: Count = 0
            capabilities: list[Name] = Field(default_factory=list)

        try:
            if args.operation == "schema":
                result = Configuration.model_json_schema()
            else:
                configured = ConfiguredPolicy.load(args.config)
                result = {"valid": True, "policy_version": configured.version}
                if args.operation == "explain":
                    request = Request.model_validate(read_config(args.request))
                    decision = configured.evaluate(
                        configured.principal(request.identity),
                        request.tool,
                        request.resource,
                        request.units,
                        frozenset(request.capabilities),
                        project_id=request.project_id,
                        arguments=request.arguments,
                    )
                    result = {"preview_only": True, **decision.to_dict()}
            print(json.dumps(result, indent=2))
            return 0
        except (ConfigurationError, SecurityError, ValidationError) as exc:
            message = (
                "Invalid explanation request" if isinstance(exc, ValidationError) else str(exc)
            )
            print(f"Configuration error: {message}", file=sys.stderr)
            return 2
    if args.command == "doctor":
        import importlib.util
        from .runners.microvm import detect_microvm_runtimes

        print(
            json.dumps(
                {
                    "docker_cli": shutil.which("docker"),
                    "microvm_runtimes": detect_microvm_runtimes(),
                    "optional_dependencies": {
                        name: importlib.util.find_spec(name) is not None
                        for name in ("fastapi", "mcp", "langgraph")
                    },
                    "host_subprocess_fallback": False,
                    "note": "Availability is not runtime isolation qualification.",
                },
                indent=2,
            )
        )
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
