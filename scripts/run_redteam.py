"""``make redteam``: deterministic, offline ``promptfoo`` MCP red-team suite.

Runs a pinned ``promptfoo`` (via ``npx``) over ``redteam/promptfooconfig.yaml``
with the custom Python provider ``redteam/supply_provider.py`` running under
this interpreter. Telemetry, update checks, sharing, remote generation and the
result cache are disabled, and every known paid-LLM credential is scrubbed from
the child environment, so the suite can never reach a model API. The gate
passes only when ``promptfoo`` exits ``0`` *and* every configured case passed.
"""

import argparse
import json
import os
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import yaml

from scripts.l3_runtime import REPO_ROOT, artifact_dir, require_tool, run

PROMPTFOO_VERSION = "0.118.0"
CONFIG = REPO_ROOT / "redteam" / "promptfooconfig.yaml"
OFFLINE_ENV: Mapping[str, str] = {
    "PROMPTFOO_DISABLE_TELEMETRY": "1",
    "PROMPTFOO_DISABLE_UPDATE": "1",
    "PROMPTFOO_DISABLE_SHARING": "1",
    "PROMPTFOO_DISABLE_REMOTE_GENERATION": "true",
    "PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION": "true",
    "PROMPTFOO_CACHE_ENABLED": "false",
    "NO_COLOR": "1",
}
SCRUBBED_PREFIXES = (
    "OPENAI_",
    "ANTHROPIC_",
    "AZURE_",
    "GOOGLE_API_KEY",
    "GEMINI_",
    "VERTEX_",
    "MISTRAL_",
    "COHERE_",
    "GROQ_",
    "HF_",
    "HUGGING",
    "REPLICATE_",
    "TOGETHER_",
    "DEEPSEEK_",
    "XAI_",
    "OPENROUTER_",
    "PERPLEXITY_",
    "FIREWORKS_",
    "VOYAGE_",
    "PROMPTFOO_API_KEY",
    "PROMPTFOO_REMOTE",
    "AWS_BEDROCK_",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
)


def redteam_env(base: Mapping[str, str] | None = None) -> dict[str, str]:
    """Child environment: offline promptfoo flags, no LLM credentials."""
    source = dict(os.environ if base is None else base)
    env = {
        key: value
        for key, value in source.items()
        if not key.upper().startswith(SCRUBBED_PREFIXES)
    }
    env.update(OFFLINE_ENV)
    env["PROMPTFOO_PYTHON"] = sys.executable
    return env


def promptfoo_command(npx: str, output: Path, config: Path = CONFIG) -> list[str]:
    """Pinned, cache-less, single-worker ``promptfoo eval`` argv."""
    return [
        npx,
        "--yes",
        f"promptfoo@{PROMPTFOO_VERSION}",
        "eval",
        "--config",
        str(config),
        "--output",
        str(output),
        "--no-cache",
        "--no-progress-bar",
        "--no-write",
        "--no-table",
        "--max-concurrency",
        "1",
    ]


def configured_cases(config: Path = CONFIG) -> int:
    """Number of red-team test cases declared in the promptfoo config."""
    data = yaml.safe_load(config.read_text(encoding="utf-8"))
    tests = data.get("tests") if isinstance(data, dict) else None
    return len(tests) if isinstance(tests, list) else 0


def _stats(report: Mapping[str, Any]) -> Mapping[str, Any]:
    results = report.get("results")
    stats = results.get("stats") if isinstance(results, dict) else None
    return stats if isinstance(stats, dict) else {}


def evaluate_report(report: Mapping[str, Any], expected_cases: int) -> list[str]:
    """Gate violations in a ``promptfoo --output`` JSON report."""
    stats = _stats(report)
    successes = int(stats.get("successes", 0))
    failures = int(stats.get("failures", 0))
    errors = int(stats.get("errors", 0))
    problems: list[str] = []
    if expected_cases <= 0:
        problems.append("no red-team cases configured")
    if failures or errors:
        problems.append(f"{failures} failed and {errors} errored red-team case(s)")
    if successes != expected_cases:
        problems.append(f"{successes}/{expected_cases} red-team cases succeeded")
    return problems


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=CONFIG)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the red-team suite; ``0`` only when every case passed."""
    args = _parse_args(argv)
    output = artifact_dir() / "redteam.json"
    output.unlink(missing_ok=True)
    expected = configured_cases(args.config)
    command = promptfoo_command(require_tool("npx"), output, args.config)
    code = run(command, env=redteam_env())
    if not output.is_file():
        print("redteam FAILED: promptfoo wrote no report", file=sys.stderr)
        return code or 1
    report = json.loads(output.read_text(encoding="utf-8"))
    problems = evaluate_report(report, expected)
    for problem in problems:
        print(f"redteam FAILED: {problem}", file=sys.stderr)
    if code != 0 or problems:
        return code or 1
    print(f"redteam passed: {expected} case(s), 0 failures, 0 LLM calls")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
