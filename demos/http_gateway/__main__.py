"""CLI entrypoint for running the HTTP gateway demo."""

import argparse
import sys
from .gateway import main as gateway_main
from .client import main as client_main


def main():
    parser = argparse.ArgumentParser(
        description="AbloEx HTTP Remote Security Gateway & Test Client Demo"
    )
    parser.add_argument(
        "--client",
        action="store_true",
        help="Run the HTTP test client against a running gateway instead of starting the gateway",
    )
    args = parser.parse_args()
    if args.client:
        return client_main()
    return gateway_main()


if __name__ == "__main__":
    sys.exit(main() or 0)
