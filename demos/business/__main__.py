"""Run from the repository root after installing AbloEx: python -m demos.business."""

import argparse
import json
from pathlib import Path

from .app import run_demo


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Simulated multi-agent read/delegate/approve/refund workflow"
    )
    parser.add_argument("--state-dir", default=".abloex_data")
    parser.add_argument("--config", help="Trusted TOML/JSON authorization configuration")
    parser.add_argument(
        "--interactive", action="store_true", help="Ask before the simulated refund"
    )
    args = parser.parse_args(argv)

    def review(action):
        print(
            json.dumps({"simulated_action": action["spec"], "digest": action["digest"]}, indent=2)
        )
        return input("Approve this simulated refund? [y/N] ").strip().lower() == "y"

    try:
        result = run_demo(
            Path(args.state_dir),
            human_review=review if args.interactive else None,
            policy_path=args.config,
        )
    except (KeyboardInterrupt, EOFError):
        parser.exit(1, "Review cancelled. No approval submitted.\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
