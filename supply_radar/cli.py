"""Zero-server CLI entrypoint for SupplyRadar."""

from __future__ import annotations

import argparse
import sys

from supply_radar import __version__


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="supply-radar",
        description="Offline SBOM, CVE reachability, and slopsquatting CLI.",
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="Print the SupplyRadar version and exit.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the SupplyRadar CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.version:
        sys.stdout.write(f"supply-radar {__version__}\n")
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
