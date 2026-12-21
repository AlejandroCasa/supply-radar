"""Newline-delimited JSON-RPC ``stdio`` transport for the SupplyRadar MCP server.

Reads one JSON-RPC message per line from stdin and writes one response per line
to stdout. Diagnostics go to stderr only, so stdout stays a clean protocol
channel. Oversized lines are drained and answered with ``-32600``.

Usage: ``python -m supply_radar.mcp_stdio [--db-path PATH]``.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import TextIO

from supply_radar import __version__
from supply_radar.config import get_settings
from supply_radar.mcp_server import (
    INVALID_REQUEST,
    MAX_MESSAGE_BYTES,
    McpServer,
    error_response,
)
from supply_radar.mcp_tools import JsonObject


class MessageTooLargeError(ValueError):
    """Raised when a stdin line exceeds ``MAX_MESSAGE_BYTES``."""


def _drain_line(stdin: TextIO) -> None:
    """Discard the remainder of an oversized line without buffering it."""
    while True:
        chunk = stdin.readline(MAX_MESSAGE_BYTES)
        if not chunk or chunk.endswith("\n"):
            return


def read_message(stdin: TextIO) -> str | None:
    """Read one bounded, stripped line (``None`` at EOF).

    Raises :class:`MessageTooLargeError` after draining an oversized line.
    """
    line = stdin.readline(MAX_MESSAGE_BYTES + 1)
    if not line:
        return None
    if len(line) > MAX_MESSAGE_BYTES and not line.endswith("\n"):
        _drain_line(stdin)
        raise MessageTooLargeError
    return line.strip()


def write_message(stdout: TextIO, message: JsonObject) -> None:
    """Write one compact JSON-RPC message followed by a newline."""
    stdout.write(json.dumps(message, separators=(",", ":")) + "\n")
    stdout.flush()


def _next_response(server: McpServer, stdin: TextIO) -> JsonObject | None | bool:
    """Process one line: a response, ``None`` (nothing to send), or ``False`` at EOF."""
    try:
        line = read_message(stdin)
    except MessageTooLargeError:
        return error_response(None, INVALID_REQUEST, "Message too large.")
    if line is None:
        return False
    return server.handle_raw(line) if line else None


def run_stdio(server: McpServer, stdin: TextIO, stdout: TextIO) -> int:
    """Serve JSON-RPC messages from ``stdin`` until EOF; returns exit code 0."""
    while (response := _next_response(server, stdin)) is not False:
        if isinstance(response, dict):
            write_message(stdout, response)
    return 0


def serve(db_path: str | None = None, stderr: TextIO | None = None) -> int:
    """Serve the read-only MCP server over the process stdio streams."""
    resolved = db_path or get_settings().db_path
    log = stderr or sys.stderr
    log.write(f"supply-radar {__version__} MCP stdio (read-only, db={resolved})\n")
    log.flush()
    try:
        return run_stdio(McpServer(resolved), sys.stdin, sys.stdout)
    except KeyboardInterrupt:
        return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the ``python -m supply_radar.mcp_stdio`` argument parser."""
    parser = argparse.ArgumentParser(
        prog="supply-radar-mcp",
        description="Read-only SupplyRadar MCP server over stdio.",
    )
    parser.add_argument(
        "--db-path",
        help="SQLite snapshot DB for read-only lookups (default: SUPPLY_DB_PATH).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Entry point for ``python -m supply_radar.mcp_stdio``."""
    args = build_parser().parse_args(argv)
    return serve(args.db_path)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
