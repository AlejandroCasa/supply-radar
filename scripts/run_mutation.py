"""``make mutation``: scoped ``mutmut`` run over the deterministic core.

The scope (``supply_radar/engine/purl.py``, ``supply_radar/secops/versions.py``
and ``supply_radar/engine/diff.py``) and the test selection live in
``pyproject.toml`` ``[tool.mutmut]``. The gate fails when no mutants are
generated, when any mutant survives (``--max-survivors``, default ``0``), when
a mutated line has no covering test, or when results are suspicious. The
``mutants/`` working tree and ``.mutmut-cache`` are always removed afterwards
unless ``--keep`` is passed.
"""

import argparse
import json
import shutil
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from scripts.l3_runtime import REPO_ROOT, run, venv_tool

MUTANTS_DIR = REPO_ROOT / "mutants"
STATS_NAME = "mutmut-cicd-stats.json"
STAT_KEYS = ("killed", "survived", "total", "no_tests", "suspicious", "timeout")


@dataclass(frozen=True)
class MutationStats:
    """The subset of ``mutmut export-cicd-stats`` the gate decides on."""

    killed: int
    survived: int
    total: int
    no_tests: int
    suspicious: int
    timeout: int

    @classmethod
    def from_json(cls, raw: str) -> "MutationStats":
        """Parse ``mutmut-cicd-stats.json`` (missing keys are an error)."""
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("mutmut stats must be a JSON object")
        values = {key: int(data[key]) for key in STAT_KEYS}
        return cls(**values)


def evaluate(stats: MutationStats, max_survivors: int = 0) -> list[str]:
    """Human-readable gate violations (empty list = gate passed)."""
    problems: list[str] = []
    if stats.total <= 0:
        problems.append("mutmut generated no mutants; check [tool.mutmut] scope")
    if stats.survived > max_survivors:
        problems.append(
            f"{stats.survived} surviving mutant(s) exceed the limit of {max_survivors}"
        )
    if stats.no_tests != 0:
        problems.append(f"{stats.no_tests} mutant(s) have no covering test")
    if stats.suspicious != 0:
        problems.append(f"{stats.suspicious} suspicious mutant result(s)")
    return problems


def mutmut_commands(max_children: int) -> list[list[str]]:
    """The ``mutmut`` invocations of a full gate run."""
    mutmut = venv_tool("mutmut")
    return [
        [mutmut, "run", "--max-children", str(max_children)],
        [mutmut, "export-cicd-stats"],
    ]


def cleanup(mutants_dir: Path = MUTANTS_DIR) -> None:
    """Remove the ``mutants/`` working copy and legacy ``.mutmut-cache``."""
    shutil.rmtree(mutants_dir, ignore_errors=True)
    (mutants_dir.parent / ".mutmut-cache").unlink(missing_ok=True)


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--max-survivors", type=int, default=0)
    parser.add_argument("--max-children", type=int, default=4)
    parser.add_argument("--keep", action="store_true", help="keep mutants/")
    return parser.parse_args(argv)


def collect_stats(mutants_dir: Path, max_children: int) -> MutationStats | None:
    """Run ``mutmut`` and parse its CI/CD stats (``None`` if none produced)."""
    for command in mutmut_commands(max_children):
        run(command)
    stats_file = mutants_dir / STATS_NAME
    if not stats_file.is_file():
        return None
    return MutationStats.from_json(stats_file.read_text(encoding="utf-8"))


def main(argv: Sequence[str] | None = None, mutants_dir: Path = MUTANTS_DIR) -> int:
    """Run the scoped mutation gate; ``0`` only when every mutant is killed."""
    args = _parse_args(argv)
    cleanup(mutants_dir)
    try:
        stats = collect_stats(mutants_dir, args.max_children)
    finally:
        if not args.keep:
            cleanup(mutants_dir)
    if stats is None:
        print("mutation gate FAILED: mutmut produced no stats", file=sys.stderr)
        return 1
    print(f"mutation stats: {stats}")
    problems = evaluate(stats, args.max_survivors)
    for problem in problems:
        print(f"mutation gate FAILED: {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
