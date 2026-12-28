"""1:1 local-to-CI parity and workflow hygiene for the ``L3`` gates.

Every gate command CI runs must be a verbatim ``Makefile`` recipe line, every
L3 gate recipe must run in CI, every action must be pinned to a full commit
SHA, and the coverage floor must agree everywhere it is declared.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

from supply_radar.engine.repository import IGNORED_DIRECTORIES

ROOT = Path(__file__).resolve().parents[1]
MAKEFILE = ROOT / "Makefile"
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
SHA_PIN = re.compile(r"^[\w.-]+/[\w.-]+(?:/[\w./-]+)?@[0-9a-f]{40}$")
TARGET = re.compile(r"^([A-Za-z0-9_-]+):(?:\s|$)")
# CI-only bootstrap steps with no local equivalent (tools are on PATH locally).
CI_ONLY_PREFIXES = ("uv run python -m scripts.install_l3_tool ",)
# Recipes whose every line must run in CI.
CI_GATED_TARGETS = (
    "security",
    "secrets",
    "sca",
    "supply-chain",
    "api-fuzz",
    "mutation",
    "redteam",
    "k8s-policy",
    "trivy-config",
    "container-policy",
    "trivy-image",
    "dast",
)
EXPECTED_JOBS = {
    "quality-l3",
    "security-l3",
    "dynamic-l3",
    "policy-l3",
    "container-l3",
}


def make_targets() -> dict[str, list[str]]:
    """``{target: [recipe lines]}`` with make's ``$$`` escapes undone."""
    targets: dict[str, list[str]] = {}
    current: str | None = None
    for line in MAKEFILE.read_text(encoding="utf-8").splitlines():
        match = TARGET.match(line)
        if match and not line.startswith("\t"):
            current = match.group(1)
            targets[current] = []
        elif line.startswith("\t") and current is not None:
            targets[current].append(line[1:].replace("$$", "$"))
    return targets


def workflow() -> dict[str, Any]:
    data = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def steps() -> list[dict[str, Any]]:
    return [step for job in workflow()["jobs"].values() for step in job["steps"]]


def ci_run_lines() -> list[str]:
    return [
        line.strip()
        for step in steps()
        if "run" in step
        for line in str(step["run"]).splitlines()
        if line.strip()
    ]


def test_workflow_has_the_five_l3_jobs() -> None:
    assert set(workflow()["jobs"]) == EXPECTED_JOBS


def test_every_ci_command_is_a_makefile_recipe_line() -> None:
    targets = make_targets()
    recipe_lines = {line for lines in targets.values() for line in lines}
    for line in ci_run_lines():
        if line.startswith(CI_ONLY_PREFIXES):
            continue
        if line.startswith("make "):
            assert line.removeprefix("make ") in targets, line
            continue
        assert line in recipe_lines, f"CI command not in Makefile: {line}"


@pytest.mark.parametrize("target", CI_GATED_TARGETS)
def test_every_l3_gate_recipe_runs_in_ci(target: str) -> None:
    lines = set(ci_run_lines())
    missing = [line for line in make_targets()[target] if line not in lines]
    assert missing == [], f"make {target} lines missing from CI: {missing}"


def test_aggregates_only_call_existing_targets() -> None:
    targets = make_targets()
    for aggregate in ("check-l3", "security-l3", "l3"):
        for line in targets[aggregate]:
            assert line.startswith("make ")
            assert line.removeprefix("make ") in targets


def test_actions_are_pinned_to_full_commit_shas() -> None:
    uses = [str(step["uses"]) for step in steps() if "uses" in step]
    assert uses
    for ref in uses:
        assert SHA_PIN.match(ref), f"unpinned action: {ref}"


def test_workflow_is_least_privilege_and_credential_free() -> None:
    data = workflow()
    assert data["permissions"] == {"contents": "read"}
    for job in data["jobs"].values():
        assert job["permissions"] == {"contents": "read"}
    for step in steps():
        if "actions/checkout" in str(step.get("uses", "")):
            assert step["with"]["persist-credentials"] is False
    assert "secrets." not in WORKFLOW.read_text(encoding="utf-8")


def test_k8s_gates_are_aggregated_and_installed_in_policy_job() -> None:
    assert {"make k8s-policy", "make trivy-config"} <= set(
        make_targets()["security-l3"]
    )
    runs = [
        str(step.get("run", "")) for step in workflow()["jobs"]["policy-l3"]["steps"]
    ]
    install = runs.index("uv run python -m scripts.install_l3_tool conftest trivy")
    assert runs.index("conftest test k8s/ --policy policy/k8s.rego") > install
    assert (
        runs.index("trivy config --severity CRITICAL,HIGH --exit-code 1 k8s/") > install
    )


def test_coverage_floor_is_ninety_everywhere() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["tool"]["coverage"]["report"]["fail_under"] == 90
    floors = re.findall(r"--cov-fail-under=(\d+)", MAKEFILE.read_text("utf-8"))
    floors += re.findall(r"--cov-fail-under=(\d+)", WORKFLOW.read_text("utf-8"))
    assert floors
    assert set(floors) == {"90"}


def test_mutation_scope_matches_the_deterministic_core() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    mutmut = pyproject["tool"]["mutmut"]
    assert mutmut["only_mutate"] == [
        "supply_radar/engine/purl.py",
        "supply_radar/secops/versions.py",
        "supply_radar/engine/diff.py",
    ]
    for test_file in mutmut["pytest_add_cli_args_test_selection"]:
        assert (ROOT / test_file).is_file()


def test_repository_scan_skips_the_mutmut_working_copy() -> None:
    assert "mutants" in IGNORED_DIRECTORIES


def test_build_context_and_git_ignore_l3_artifacts() -> None:
    dockerignore = set((ROOT / ".dockerignore").read_text("utf-8").split())
    gitignore = set((ROOT / ".gitignore").read_text("utf-8").split())
    assert {"redteam", "dast", "security", "build", "dist", "mutants"} <= dockerignore
    assert {"build/", "dist/", "mutants/", ".mutmut-cache"} <= gitignore
