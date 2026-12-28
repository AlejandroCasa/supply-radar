"""``make supply-chain`` (part 1): ``guarddog`` malicious-package verification.

Exports the locked runtime closure from ``uv.lock`` (``uv export --frozen
--no-dev``), runs ``guarddog pypi verify`` (pinned via ``uvx``) with JSON output
over it, and gates on guarddog *threat* risks:

* every risk must be allowlisted for that exact ``package`` + ``version`` +
  ``rule`` in ``security/guarddog-allowlist.yaml`` (with a written ``reason``);
* any per-package scan error, or an empty scan, fails the gate;
* ``capability-*`` signals are informational and never gate.

Stale allowlist entries (no longer matching any risk) are reported so the
allowlist shrinks as upstream packages change.
"""

import argparse
import json
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from scripts.l3_runtime import (
    REPO_ROOT,
    artifact_dir,
    capture,
    export_runtime_command,
    run,
)

GUARDDOG_VERSION = "3.2.0"
ALLOWLIST = REPO_ROOT / "security" / "guarddog-allowlist.yaml"
REQUIREMENTS_NAME = "requirements.runtime.txt"


@dataclass(frozen=True, order=True)
class RiskKey:
    """A guarddog threat risk identity used for allowlisting."""

    package: str
    version: str
    rule: str


def guarddog_command(requirements: Path) -> list[str]:
    """Pinned ``guarddog pypi verify`` argv with JSON output."""
    return [
        "uvx",
        f"guarddog@{GUARDDOG_VERSION}",
        "pypi",
        "verify",
        str(requirements),
        "--output-format",
        "json",
    ]


def load_allowlist(path: Path = ALLOWLIST) -> set[RiskKey]:
    """Reviewed ``(package, version, rule)`` triples; each needs a reason."""
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    keys: set[RiskKey] = set()
    for entry in data.get("allow") or []:
        if not str(entry.get("reason", "")).strip():
            raise ValueError(f"allowlist entry without a reason: {entry}")
        keys.add(
            RiskKey(
                str(entry["package"]).lower(),
                str(entry["version"]),
                str(entry["rule"]),
            )
        )
    return keys


def _risks(entry: Mapping[str, Any]) -> Iterable[RiskKey]:
    result = entry.get("result") or {}
    package = str(entry.get("dependency", "")).lower()
    version = str(entry.get("version") or result.get("package_version") or "")
    for risk in result.get("risks") or []:
        yield RiskKey(package, version, str(risk.get("threat_rule", "unknown")))


def evaluate(
    report: Sequence[Mapping[str, Any]], allowlist: set[RiskKey]
) -> tuple[list[str], list[RiskKey]]:
    """``(problems, stale_allowlist_entries)`` for a guarddog JSON report."""
    if not report:
        return ["guarddog scanned no packages"], sorted(allowlist)
    problems: list[str] = []
    seen: set[RiskKey] = set()
    for entry in report:
        errors = (entry.get("result") or {}).get("errors")
        if errors:
            problems.append(f"{entry.get('dependency')}: scan error {errors}")
        for key in _risks(entry):
            seen.add(key)
            if key not in allowlist:
                problems.append(
                    f"unreviewed risk {key.rule} in {key.package}=={key.version}"
                )
    return sorted(set(problems)), sorted(allowlist - seen)


def parse_report(stdout: str) -> list[Mapping[str, Any]] | None:
    """Decode guarddog's JSON array (``None`` when no usable report)."""
    try:
        report = json.loads(stdout)
    except ValueError:
        return None
    return report if isinstance(report, list) else None


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "requirements",
        type=Path,
        nargs="?",
        default=None,
        help="pre-exported requirements file (default: export from uv.lock)",
    )
    parser.add_argument("--allowlist", type=Path, default=ALLOWLIST)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """Verify the runtime closure; ``0`` only when every risk is reviewed."""
    args = _parse_args(argv)
    requirements: Path | None = args.requirements
    if requirements is None:
        requirements = artifact_dir() / REQUIREMENTS_NAME
        if run(export_runtime_command(requirements)) != 0:
            print("guarddog FAILED: could not export uv.lock", file=sys.stderr)
            return 1
    allowlist = load_allowlist(args.allowlist)
    code, stdout = capture(guarddog_command(requirements))
    report = parse_report(stdout)
    if report is None:
        print("guarddog FAILED: no JSON report produced", file=sys.stderr)
        return code or 1
    problems, stale = evaluate(report, allowlist)
    for key in stale:
        print(f"guarddog note: stale allowlist entry {key}")
    for problem in problems:
        print(f"guarddog FAILED: {problem}", file=sys.stderr)
    if code != 0 or problems:
        return code or 1
    print(f"guarddog passed: {len(report)} package(s), all risks reviewed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
