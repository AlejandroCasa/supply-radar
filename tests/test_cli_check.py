"""Tests for ``supply-radar check`` and the offline CI gate evaluator."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from supply_radar import __version__
from supply_radar.cli import EXIT_GATE_FAILED, EXIT_OK, EXIT_USAGE, artifact_uri, main
from supply_radar.engine.models import MAX_INPUT_BYTES
from supply_radar.engine.scenarios import SCENARIOS, get_scenario
from supply_radar.engine.service import analyze_content
from supply_radar.exporters.brief import BRIEF_MARKER
from supply_radar.schemas import AnalyzeResponse
from supply_radar.secops.gates import (
    GateConfig,
    evaluate_gates,
    license_term_matches,
    parse_deny_licenses,
)

UV = "uv.lock"
NPM = "package-lock.json"
SBOM = "ledger-worker.cdx.json"

CaptureFixture = pytest.CaptureFixture[str]


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Write every built-in scenario into a temporary working directory."""
    for scenario in SCENARIOS:
        (tmp_path / scenario.filename).write_text(scenario.content, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _analysis(scenario_id: str) -> AnalyzeResponse:
    scenario = get_scenario(scenario_id)
    assert scenario is not None
    return analyze_content(scenario.content, scenario.input_format, scenario.filename)


def _base_npm_lock(path: Path) -> Path:
    """Write an npm base lockfile without the vulnerable ``handlebars`` dev tree."""
    scenario = get_scenario("npm-transitive-pollution")
    assert scenario is not None
    data: dict[str, Any] = json.loads(scenario.content)
    packages = data["packages"]
    del packages[""]["devDependencies"]
    for name in ("handlebars", "neo-async", "source-map", "wordwrap"):
        del packages[f"node_modules/{name}"]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _check(*args: str) -> int:
    return main(["check", *args])


# --------------------------------------------------------------------------- #
# Gate evaluator
# --------------------------------------------------------------------------- #


def test_parse_deny_licenses_splits_and_deduplicates() -> None:
    assert parse_deny_licenses(["GPL-3.0, AGPL", " ,copyleft", "AGPL"]) == (
        "GPL-3.0",
        "AGPL",
        "copyleft",
    )
    assert parse_deny_licenses([]) == ()


@pytest.mark.parametrize(
    ("license_expression", "category", "term", "expected"),
    [
        ("GPL-3.0-only", "copyleft", "gpl-3.0", True),
        ("AGPL-3.0-only", "copyleft", "AGPL", True),
        ("MIT", "permissive", "GPL", False),
        (None, "unknown", "GPL", False),
        (None, "unknown", "unknown", True),
        ("LGPL-2.1-only", "weak_copyleft", "weak-copyleft", True),
        ("LGPL-2.1-only", "weak_copyleft", "copyleft", False),
        ("MIT", "permissive", "Permissive", True),
    ],
)
def test_license_term_matches(
    license_expression: str | None, category: Any, term: str, expected: bool
) -> None:
    assert license_term_matches(license_expression, category, term) is expected


def test_empty_gate_config_always_passes() -> None:
    report = evaluate_gates(_analysis("ai-slopsquatting-python"), GateConfig())
    assert report.passed is True
    assert report.verdict == "pass"
    assert report.checks == ()


def test_gates_report_every_configured_check_in_order() -> None:
    config = GateConfig(
        max_risk_score=10, fail_on_slopsquat=True, deny_licenses=("unknown",)
    )
    report = evaluate_gates(_analysis("ai-slopsquatting-python"), config)
    assert report.verdict == "fail"
    assert [c.name for c in report.checks] == [
        "max_risk_score",
        "fail_on_slopsquat",
        "deny_licenses",
    ]
    risk, slop, licenses = report.checks
    assert risk.violations == ("Blast radius score 42 > 10",)
    assert risk.threshold == "<= 10"
    assert "reqeusts (typosquatting, imitates requests)" in slop.violations
    assert slop.observed == "2"
    assert len(licenses.violations) == 22
    assert all("payments-api" not in v for v in licenses.violations)


def test_license_gate_excludes_roots_and_reports_matches() -> None:
    report = evaluate_gates(
        _analysis("unpinned-docker-copyleft"),
        GateConfig(deny_licenses=("GPL-3.0", "unknown")),
    )
    (check,) = report.checks
    assert check.passed is False
    joined = "\n".join(check.violations)
    assert "bash@5.2.15-2 (GPL-3.0-only; copyleft) matches 'GPL-3.0'" in joined
    assert "pymupdf@1.24.10 (AGPL-3.0-only; copyleft) matches 'GPL-3.0'" in joined
    assert "readline-shim (GPL-3.0-only OR LicenseRef-Commercial;" in joined
    assert "ledger-rules@main (none; unknown) matches 'unknown'" in joined
    assert "ledger-worker" not in joined.replace("ledger-worker.cdx", "")


# --------------------------------------------------------------------------- #
# CLI: top level
# --------------------------------------------------------------------------- #


def test_version_and_help_are_preserved(capsys: CaptureFixture) -> None:
    assert main(["--version"]) == EXIT_OK
    assert capsys.readouterr().out == f"supply-radar {__version__}\n"
    assert main([]) == EXIT_OK
    out = capsys.readouterr().out
    assert "usage: supply-radar" in out
    assert "check" in out
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0


def test_check_help_lists_gate_options(capsys: CaptureFixture) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["check", "--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    for option in (
        "--max-risk-score",
        "--fail-on-slopsquat",
        "--deny-licenses",
        "--sarif-out",
        "--brief-out",
        "--base",
        "--format",
        "--output",
    ):
        assert option in out


# --------------------------------------------------------------------------- #
# CLI: gate exit codes
# --------------------------------------------------------------------------- #


def test_check_without_gates_passes(workspace: Path, capsys: CaptureFixture) -> None:
    assert _check(UV) == EXIT_OK
    out = capsys.readouterr().out
    assert f"SupplyRadar {__version__} check: uv.lock (uv.lock)" in out
    assert "Blast radius score: 42/100" in out
    assert "Gates: none configured" in out
    assert out.endswith("Verdict: PASS\n")


def test_check_passing_gates_exit_zero(workspace: Path, capsys: CaptureFixture) -> None:
    code = _check(
        NPM,
        "--max-risk-score",
        "42",
        "--fail-on-slopsquat",
        "--deny-licenses",
        "copyleft,unknown",
    )
    assert code == EXIT_OK
    out = capsys.readouterr().out
    assert "Gate max_risk_score: PASS (observed 42; threshold <= 42)" in out
    assert "Gate fail_on_slopsquat: PASS" in out
    assert "Gate deny_licenses: PASS (observed 0 denied" in out


def test_check_max_risk_score_fails(workspace: Path, capsys: CaptureFixture) -> None:
    assert _check(NPM, "--max-risk-score", "41") == EXIT_GATE_FAILED
    out = capsys.readouterr().out
    assert "Gate max_risk_score: FAIL" in out
    assert "  - Blast radius score 42 > 41" in out
    assert out.endswith("Verdict: FAIL\n")


def test_check_fail_on_slopsquat_fails(workspace: Path, capsys: CaptureFixture) -> None:
    assert _check(UV, "--fail-on-slopsquat") == EXIT_GATE_FAILED
    out = capsys.readouterr().out
    assert "fastapi-jwt-helper (ai_slopsquatting, imitates fastapi)" in out


@pytest.mark.parametrize(
    "deny",
    [
        ["--deny-licenses", "GPL-3.0"],
        ["--deny-licenses", "AGPL"],
        ["--deny-licenses", "copyleft"],
        ["--deny-licenses", "MIT", "--deny-licenses", "source-available,unknown"],
    ],
)
def test_check_deny_licenses_fails(workspace: Path, deny: list[str]) -> None:
    assert _check(SBOM, *deny) == EXIT_GATE_FAILED


def test_check_deny_licenses_matches_permissive_npm(workspace: Path) -> None:
    assert _check(NPM, "--deny-licenses", "BSD-3") == EXIT_GATE_FAILED
    assert _check(NPM, "--deny-licenses", "GPL") == EXIT_OK


# --------------------------------------------------------------------------- #
# CLI: artifacts and output formats
# --------------------------------------------------------------------------- #


def test_failed_gate_still_writes_sarif_and_brief(
    workspace: Path, capsys: CaptureFixture
) -> None:
    sarif_path = workspace / "reports" / "nested" / "supply.sarif"
    brief_path = workspace / "reports" / "brief.md"
    code = _check(
        UV,
        "--fail-on-slopsquat",
        "--sarif-out",
        str(sarif_path),
        "--brief-out",
        str(brief_path),
    )
    assert code == EXIT_GATE_FAILED
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    location = sarif["runs"][0]["results"][0]["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "uv.lock"
    brief = brief_path.read_text(encoding="utf-8")
    assert brief.startswith(BRIEF_MARKER)
    assert "**Verdict: FAIL**" in brief
    assert "\r\n" not in brief_path.read_bytes().decode("utf-8")
    assert "Verdict: FAIL" in capsys.readouterr().out


def test_output_json(workspace: Path, capsys: CaptureFixture) -> None:
    assert _check(NPM, "--output", "json", "--max-risk-score", "90") == EXIT_OK
    document = json.loads(capsys.readouterr().out)
    assert document["tool"] == {"name": "SupplyRadar", "version": __version__}
    assert document["artifact_uri"] == "package-lock.json"
    assert document["gates"]["verdict"] == "pass"
    assert document["gates"]["checks"][0]["name"] == "max_risk_score"
    assert document["analysis"]["summary"]["blast_radius_score"] == 42
    assert document["diff"] is None


def test_output_sarif(workspace: Path, capsys: CaptureFixture) -> None:
    assert _check(SBOM, "--output", "sarif") == EXIT_OK
    log = json.loads(capsys.readouterr().out)
    assert log["runs"][0]["tool"]["driver"]["name"] == "SupplyRadar"
    assert log["runs"][0]["artifacts"][0]["location"]["uri"] == SBOM


def test_output_brief(workspace: Path, capsys: CaptureFixture) -> None:
    assert _check(SBOM, "--output", "brief", "--deny-licenses", "AGPL") == 1
    brief = capsys.readouterr().out
    assert brief.startswith(BRIEF_MARKER)
    assert brief.count("<details>") == 3
    assert "| <code>deny_licenses</code> | **FAIL** |" in brief


def test_base_diff_in_text_json_and_brief(
    workspace: Path, capsys: CaptureFixture
) -> None:
    base = _base_npm_lock(workspace / "base" / NPM)
    assert _check(NPM, "--base", str(base)) == EXIT_OK
    text = capsys.readouterr().out
    assert "PR diff vs base: increased_risk" in text
    assert "new CVEs" in text

    assert _check(NPM, "--base", str(base), "--output", "json") == EXIT_OK
    diff = json.loads(capsys.readouterr().out)["diff"]
    added = {item["name"] for item in diff["added_packages"]}
    assert {"handlebars", "neo-async", "source-map", "wordwrap"} <= added
    introduced = {v["advisory_id"] for v in diff["introduced_vulnerabilities"]}
    assert "GHSA-f2jv-r9rf-7988" in introduced

    assert _check(NPM, "--base", str(base), "--output", "brief") == EXIT_OK
    brief = capsys.readouterr().out
    assert "<summary>PR Diff vs Base (increased_risk)</summary>" in brief
    assert "#### Newly introduced CVEs" in brief

    assert _check(NPM, "--base", str(base), "--output", "sarif") == EXIT_OK
    run = json.loads(capsys.readouterr().out)["runs"][0]
    states = {r["ruleId"]: r["baselineState"] for r in run["results"]}
    assert states["GHSA-f2jv-r9rf-7988"] == "new"
    assert states["GHSA-35jh-r3h4-6jhm"] == "unchanged"


def test_format_override(workspace: Path) -> None:
    scenario = get_scenario("ai-slopsquatting-python")
    assert scenario is not None
    custom = workspace / "deps.txt"
    custom.write_text(scenario.content, encoding="utf-8")
    assert _check(str(custom), "--format", "uv.lock") == EXIT_OK
    assert _check(str(custom)) == EXIT_OK


def test_artifact_uri_is_relative_or_posix(
    workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert artifact_uri(workspace / "sub" / "uv.lock") == "sub/uv.lock"
    inner = workspace / "inner"
    inner.mkdir()
    monkeypatch.chdir(inner)
    outside = workspace / "uv.lock"
    assert artifact_uri(outside) == outside.as_posix()


# --------------------------------------------------------------------------- #
# CLI: error paths (exit code 2)
# --------------------------------------------------------------------------- #


def _assert_usage_error(code: int, capsys: CaptureFixture, fragment: str) -> None:
    assert code == EXIT_USAGE
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "supply-radar check: error:" in captured.err
    assert fragment in captured.err


def test_missing_target(workspace: Path, capsys: CaptureFixture) -> None:
    _assert_usage_error(_check("nope.lock"), capsys, "input file not found")


def test_directory_target(workspace: Path, capsys: CaptureFixture) -> None:
    # Directories are repository scans; one without artifacts still exits 2.
    (workspace / "adir").mkdir()
    _assert_usage_error(
        _check("adir"), capsys, "no supported supply-chain artifacts found"
    )


def test_missing_base(workspace: Path, capsys: CaptureFixture) -> None:
    _assert_usage_error(_check(UV, "--base", "gone.lock"), capsys, "gone.lock")


def test_undecodable_target(workspace: Path, capsys: CaptureFixture) -> None:
    (workspace / "bad.lock").write_bytes(b"\xff\xfe\x00bad")
    _assert_usage_error(_check("bad.lock"), capsys, "cannot read")


def test_unparseable_target(workspace: Path, capsys: CaptureFixture) -> None:
    (workspace / "notes.txt").write_text("hello world\n", encoding="utf-8")
    _assert_usage_error(_check("notes.txt"), capsys, "Unable to detect input format")


def test_empty_target(workspace: Path, capsys: CaptureFixture) -> None:
    (workspace / "empty.lock").write_text("   \n", encoding="utf-8")
    code = _check("empty.lock", "--format", "uv.lock")
    _assert_usage_error(code, capsys, "Input content is empty")


def test_wrong_format_override(workspace: Path, capsys: CaptureFixture) -> None:
    code = _check(UV, "--format", "package-lock.json")
    _assert_usage_error(code, capsys, "uv.lock")


def test_oversized_target(workspace: Path, capsys: CaptureFixture) -> None:
    (workspace / "huge.lock").write_bytes(b"#" * (MAX_INPUT_BYTES + 1))
    _assert_usage_error(_check("huge.lock"), capsys, "byte limit")


def test_unwritable_artifact(workspace: Path, capsys: CaptureFixture) -> None:
    (workspace / "blocker").write_text("file", encoding="utf-8")
    code = _check(UV, "--sarif-out", "blocker/out.sarif")
    _assert_usage_error(code, capsys, "cannot write")


@pytest.mark.parametrize(
    "argv",
    [
        ["check"],
        ["check", UV, "--max-risk-score", "101"],
        ["check", UV, "--max-risk-score", "-1"],
        ["check", UV, "--max-risk-score", "abc"],
        ["check", UV, "--output", "xml"],
        ["check", UV, "--format", "gradle.lockfile"],
        ["bogus"],
    ],
)
def test_invalid_usage_exits_two(
    workspace: Path, capsys: CaptureFixture, argv: list[str]
) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(argv)
    assert excinfo.value.code == EXIT_USAGE
    assert "error:" in capsys.readouterr().err
