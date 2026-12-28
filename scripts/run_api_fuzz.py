"""``make api-fuzz``: bounded ``schemathesis`` OpenAPI contract fuzz.

Boots the real FastAPI app (``supply_radar.main:app``) under ``uvicorn`` on an
ephemeral ``127.0.0.1`` port with a throwaway SQLite snapshot database
(``SUPPLY_DB_PATH`` in a temp dir), waits for ``/healthz``, then runs a seeded,
example-bounded ``schemathesis`` smoke enforcing ``not_a_server_error``,
``status_code_conformance`` and ``response_schema_conformance``. The server is
always stopped on exit.
"""

import argparse
import os
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path

from scripts.l3_runtime import (
    LOOPBACK,
    REPO_ROOT,
    artifact_dir,
    free_port,
    loopback_url,
    run,
    stop_process,
    venv_tool,
    wait_for_http,
)

CHECKS = "not_a_server_error,status_code_conformance,response_schema_conformance"
DEFAULT_SEED = 20261228
DEFAULT_MAX_EXAMPLES = 20
APP = "supply_radar.main:app"
HEALTH_PATH = "/healthz"


def server_command(port: int) -> list[str]:
    """``uvicorn`` argv bound strictly to loopback."""
    return [
        sys.executable,
        "-m",
        "uvicorn",
        APP,
        "--host",
        LOOPBACK,
        "--port",
        str(port),
        "--log-level",
        "warning",
    ]


def server_env(db_path: Path, base: Mapping[str, str] | None = None) -> dict[str, str]:
    """Environment isolating the fuzzed server's snapshot database."""
    env = dict(os.environ if base is None else base)
    env["SUPPLY_DB_PATH"] = str(db_path)
    env["SUPPLY_ENV"] = "ci"
    return env


def fuzz_command(
    port: int,
    report_dir: Path,
    *,
    max_examples: int = DEFAULT_MAX_EXAMPLES,
    seed: int = DEFAULT_SEED,
    max_time: int | None = None,
) -> list[str]:
    """Deterministic, example-bounded ``schemathesis run`` argv.

    ``max_time`` is opt-in: the default run is bounded by ``--max-examples``
    per operation so every invocation explores the same seeded inputs.
    """
    budget = [] if max_time is None else ["--max-time", str(max_time)]
    return [
        venv_tool("schemathesis"),
        "run",
        loopback_url(port, "/openapi.json"),
        "--checks",
        CHECKS,
        "--phases",
        "examples,coverage,fuzzing",
        "--max-examples",
        str(max_examples),
        "--seed",
        str(seed),
        *budget,
        "--workers",
        "1",
        "--request-timeout",
        "30",
        "--generation-database",
        "none",
        "--no-color",
        "--report",
        "junit",
        "--report-dir",
        str(report_dir),
    ]


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--max-examples", type=int, default=DEFAULT_MAX_EXAMPLES)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--max-time", type=int, default=None)
    parser.add_argument("--startup-timeout", type=float, default=60.0)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the OpenAPI contract fuzz; ``0`` only on a clean schemathesis run."""
    args = _parse_args(argv)
    port = free_port()
    report_dir = artifact_dir() / "schemathesis"
    with tempfile.TemporaryDirectory(prefix="supply-fuzz-") as scratch:
        server = subprocess.Popen(
            server_command(port),
            cwd=REPO_ROOT,
            env=server_env(Path(scratch) / "fuzz.db"),
        )
        try:
            health = loopback_url(port, HEALTH_PATH)
            if not wait_for_http(health, args.startup_timeout):
                print("api-fuzz FAILED: server never became healthy", file=sys.stderr)
                return 1
            # cwd=scratch keeps schemathesis' replay cache per-run and hermetic.
            return run(
                fuzz_command(
                    port,
                    report_dir,
                    max_examples=args.max_examples,
                    seed=args.seed,
                    max_time=args.max_time,
                ),
                cwd=Path(scratch),
            )
        finally:
            stop_process(server)


if __name__ == "__main__":
    raise SystemExit(main())
