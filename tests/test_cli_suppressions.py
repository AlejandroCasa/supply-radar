"""CLI, SARIF, and brief tests for TTL suppressions and ``--fail-on-new-only``."""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from supply_radar.cli import (
    EXIT_GATE_FAILED,
    EXIT_OK,
    EXIT_USAGE,
    CheckInputError,
    as_of_instant,
    baseline_snapshot,
    default_ignore_path,
    main,
)
from supply_radar.engine.scenarios import SCENARIOS, get_scenario
from supply_radar.engine.service import analyze_content
from supply_radar.exporters.brief import render_pr_brief
from supply_radar.exporters.sarif import to_sarif
from supply_radar.schemas import AnalyzeResponse
from supply_radar.secops.gates import GateConfig, evaluate_gates
from supply_radar.secops.suppressions import (
    DEFAULT_IGNORE_FILE,
    apply_suppressions,
    parse_ignore_document,
)

UV = "uv.lock"
NPM = "package-lock.json"
AS_OF = "2027-01-15"
AS_OF_INSTANT = datetime(2027, 1, 15, tzinfo=UTC)
FUTURE = "2027-06-30"
PAST = "2026-12-31"
STARLETTE_GHSA = "GHSA-2c2j-9gv5-cj73"
HANDLEBARS_GHSA = "GHSA-f2jv-r9rf-7988"
SLOP_FINDING = "ai_slopsquatting:pypi:fastapi-jwt-helper@0.3.1"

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


def _check(*args: str) -> int:
    return main(["check", *args])


def _entry(**overrides: object) -> dict[str, object]:
    entry: dict[str, object] = {
        "id": "SR-CVE",
        "vulnerability": "CVE-2025-54121",
        "package": "starlette",
        "ecosystem": "pypi",
        "justification": "Starlette multipart parsing is not exposed.",
        "expires": FUTURE,
    }
    entry.update(overrides)
    return {k: v for k, v in entry.items() if v is not None}


def _slop_entry() -> dict[str, object]:
    return _entry(
        id="SR-SLOP",
        vulnerability=None,
        package=None,
        ecosystem=None,
        finding=SLOP_FINDING,
        justification="Internal package, verified owner.",
    )


def _write_ignore(path: Path, *entries: dict[str, object]) -> Path:
    path.write_text(json.dumps({"suppressions": list(entries)}), encoding="utf-8")
    return path


def _write_vex(path: Path) -> Path:
    document = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.test/vex/1",
        "author": "SecOps",
        "timestamp": "2027-01-01T00:00:00Z",
        "version": 1,
        "statements": [
            {
                "vulnerability": {"name": "CVE-2021-23369"},
                "products": [{"@id": "pkg:npm/handlebars@4.7.6"}],
                "status": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path",
                "impact_statement": "Templates are compiled at build time only.",
                "expires": FUTURE,
            }
        ],
    }
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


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


# --------------------------------------------------------------------------- #
# --as-of parsing
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2027-01-15", datetime(2027, 1, 15, tzinfo=UTC)),
        (" 2027-01-15T10:30:00 ", datetime(2027, 1, 15, 10, 30, tzinfo=UTC)),
        (
            "2027-01-15T10:30:00+02:00",
            datetime(2027, 1, 15, 10, 30, tzinfo=timezone(timedelta(hours=2))),
        ),
    ],
)
def test_as_of_instant_parses_dates_and_datetimes(
    value: str, expected: datetime
) -> None:
    parsed = as_of_instant(value)
    assert parsed == expected
    assert parsed.utcoffset() == expected.utcoffset()


@pytest.mark.parametrize("value", ["tomorrow", "2027-13-01", ""])
def test_as_of_instant_rejects_invalid_values(value: str) -> None:
    with pytest.raises(argparse.ArgumentTypeError, match="invalid ISO-8601"):
        as_of_instant(value)


def test_invalid_as_of_is_a_usage_error(
    workspace: Path, capsys: CaptureFixture
) -> None:
    with pytest.raises(SystemExit) as excinfo:
        _check(UV, "--as-of", "soon")
    assert excinfo.value.code == EXIT_USAGE
    assert "invalid ISO-8601" in capsys.readouterr().err


def test_check_help_lists_suppression_options(capsys: CaptureFixture) -> None:
    with pytest.raises(SystemExit):
        main(["check", "--help"])
    out = capsys.readouterr().out
    for flag in ("--ignore-file", "--vex", "--as-of", "--fail-on-new-only"):
        assert flag in out


# --------------------------------------------------------------------------- #
# --ignore-file / --vex through the CLI
# --------------------------------------------------------------------------- #


def test_ignore_file_suppresses_risk_from_gates_but_keeps_it_visible(
    workspace: Path, capsys: CaptureFixture
) -> None:
    assert _check(UV, "--fail-on-slopsquat") == EXIT_GATE_FAILED
    capsys.readouterr()
    typo = _entry(
        id="SR-TYPO",
        vulnerability=None,
        category="typosquatting",
        package="reqeusts",
        justification="Vendored fork, pinned by digest.",
    )
    ignore = _write_ignore(
        workspace / "custom-ignore.yaml", _entry(), _slop_entry(), typo
    )
    code = _check(
        UV, "--ignore-file", str(ignore), "--as-of", AS_OF, "--fail-on-slopsquat"
    )
    out = capsys.readouterr().out
    assert code == EXIT_OK, out
    assert "Suppressions: " in out
    assert "0 expired" in out
    assert "(as of 2027-01-15T00:00:00Z)" in out
    assert f"suppressed vulnerability {STARLETTE_GHSA} (starlette) by SR-CVE" in out
    assert f"suppressed finding {SLOP_FINDING}" in out
    assert "(reqeusts) by SR-TYPO" in out
    assert "expired_suppressions" in out


def test_default_ignore_file_is_auto_detected_and_expiry_fails_closed(
    workspace: Path, capsys: CaptureFixture
) -> None:
    _write_ignore(workspace / DEFAULT_IGNORE_FILE, _entry(id="OLD", expires=PAST))
    code = _check(UV, "--as-of", AS_OF)
    out = capsys.readouterr().out
    assert code == EXIT_GATE_FAILED
    assert "EXPIRED OLD on 2027-01-01T00:00:00Z" in out
    assert "Risk suppression 'OLD' expired on 2027-01-01T00:00:00Z" in out
    assert "Verdict: FAIL" in out


def test_explicit_ignore_file_overrides_default(
    workspace: Path, capsys: CaptureFixture
) -> None:
    _write_ignore(workspace / DEFAULT_IGNORE_FILE, _entry(id="OLD", expires=PAST))
    explicit = _write_ignore(workspace / "explicit.yaml", _entry())
    assert _check(UV, "--ignore-file", str(explicit), "--as-of", AS_OF) == EXIT_OK
    out = capsys.readouterr().out
    assert "EXPIRED" not in out
    assert "by SR-CVE" in out


def _external_repo(workspace: Path) -> Path:
    """Copy the uv.lock scenario into a sibling directory outside the CWD root."""
    external = workspace / "external-repo"
    external.mkdir()
    (external / UV).write_text((workspace / UV).read_text("utf-8"), "utf-8")
    return external


def test_default_ignore_path_is_relative_to_target(tmp_path: Path) -> None:
    lockfile = tmp_path / UV
    lockfile.write_text("", encoding="utf-8")
    assert default_ignore_path(tmp_path) == tmp_path / DEFAULT_IGNORE_FILE
    assert default_ignore_path(lockfile) == tmp_path / DEFAULT_IGNORE_FILE
    assert default_ignore_path(Path(UV)) == Path(DEFAULT_IGNORE_FILE)
    assert default_ignore_path(Path(".")) == Path(DEFAULT_IGNORE_FILE)


def test_cwd_ignore_file_is_not_applied_to_external_directory_target(
    workspace: Path, capsys: CaptureFixture
) -> None:
    _write_ignore(workspace / DEFAULT_IGNORE_FILE, _entry(id="OLD", expires=PAST))
    external = _external_repo(workspace)
    assert _check(str(external), "--as-of", AS_OF, "--output", "json") == EXIT_OK
    document = json.loads(capsys.readouterr().out)
    assert document["suppressions"] is None


@pytest.mark.parametrize("as_file", [False, True])
def test_target_ignore_file_is_auto_detected(
    workspace: Path, capsys: CaptureFixture, as_file: bool
) -> None:
    external = _external_repo(workspace)
    _write_ignore(external / DEFAULT_IGNORE_FILE, _entry(id="EXT", expires=PAST))
    target = external / UV if as_file else external
    code = _check(str(target), "--as-of", AS_OF)
    out = capsys.readouterr().out
    assert code == EXIT_GATE_FAILED
    assert "EXPIRED EXT on 2027-01-01T00:00:00Z" in out


def test_no_suppression_file_keeps_legacy_output(
    workspace: Path, capsys: CaptureFixture
) -> None:
    assert _check(UV, "--output", "json") == EXIT_OK
    document = json.loads(capsys.readouterr().out)
    assert document["suppressions"] is None
    assert document["gates"]["mode"] == "full"


@pytest.mark.parametrize(
    "content",
    [
        '{"suppressions": [{"id": "X", "vulnerability": "CVE-1"}]}',
        "suppressions: [unclosed",
    ],
)
def test_malformed_suppression_is_a_usage_error(
    workspace: Path, capsys: CaptureFixture, content: str
) -> None:
    bad = workspace / "bad.yaml"
    bad.write_text(content, encoding="utf-8")
    assert _check(UV, "--ignore-file", str(bad)) == EXIT_USAGE
    assert "invalid suppression" in capsys.readouterr().err


def test_missing_suppression_file_is_a_usage_error(
    workspace: Path, capsys: CaptureFixture
) -> None:
    assert _check(UV, "--vex", "missing.vex.json") == EXIT_USAGE
    assert "not found" in capsys.readouterr().err


def test_vex_json_output_carries_suppression_report(
    workspace: Path, capsys: CaptureFixture
) -> None:
    vex = _write_vex(workspace / "audit.vex.json")
    code = _check(NPM, "--vex", str(vex), "--as-of", AS_OF, "--output", "json")
    assert code == EXIT_OK
    document = json.loads(capsys.readouterr().out)
    report = document["suppressions"]
    assert report["as_of"] == "2027-01-15T00:00:00Z"
    assert report["origins"] == [vex.as_posix()]
    (applied,) = report["suppressed"]
    assert applied["target_id"] == HANDLEBARS_GHSA
    assert applied["source"] == "openvex"
    assert applied["status"] == "not_affected"
    # The audited analysis keeps the suppressed CVE for auditability.
    advisories = {v["advisory_id"] for v in document["analysis"]["vulnerabilities"]}
    assert HANDLEBARS_GHSA in advisories
    assert [c["name"] for c in document["gates"]["checks"]] == ["expired_suppressions"]


def test_vex_sarif_output_marks_results_suppressed(
    workspace: Path, capsys: CaptureFixture
) -> None:
    vex = _write_vex(workspace / "audit.vex.json")
    code = _check(NPM, "--vex", str(vex), "--as-of", AS_OF, "--output", "sarif")
    assert code == EXIT_OK
    run = json.loads(capsys.readouterr().out)["runs"][0]
    by_rule = {r["ruleId"]: r for r in run["results"]}
    (suppression,) = by_rule[HANDLEBARS_GHSA]["suppressions"]
    assert suppression["kind"] == "external"
    assert suppression["status"] == "accepted"
    assert suppression["justification"]
    assert suppression["properties"]["source"] == "openvex"
    assert suppression["properties"]["expires"] == "2027-07-01T00:00:00Z"
    assert suppression["properties"]["vexStatus"] == "not_affected"
    unsuppressed = [r for r in run["results"] if r["ruleId"] != HANDLEBARS_GHSA]
    assert unsuppressed
    assert all("suppressions" not in r for r in unsuppressed)
    properties = run["properties"]
    assert properties["suppressed_count"] == 1
    assert properties["expired_suppression_count"] == 0
    assert properties["suppressions_as_of"] == "2027-01-15T00:00:00Z"


def test_brief_output_lists_active_and_expired_suppressions(
    workspace: Path, capsys: CaptureFixture
) -> None:
    ignore = _write_ignore(
        workspace / "ignore.yaml",
        _entry(),
        _entry(id="OLD", vulnerability="CVE-0000-0001", expires=PAST),
    )
    code = _check(
        UV, "--ignore-file", str(ignore), "--as-of", AS_OF, "--output", "brief"
    )
    brief = capsys.readouterr().out
    assert code == EXIT_GATE_FAILED
    assert "### Risk Suppressions" in brief
    assert "1 item(s) suppressed by 1 active rule(s); 1 expired" in brief
    assert "| Expired rule | Source | Justification | Expired |" in brief
    assert "**2027-01-01T00:00:00Z**" in brief
    assert "<summary>Suppressed items (audit trail)</summary>" in brief
    assert f"<code>{STARLETTE_GHSA}</code>" in brief
    assert "| <code>expired_suppressions</code> | **FAIL** |" in brief


# --------------------------------------------------------------------------- #
# --fail-on-new-only
# --------------------------------------------------------------------------- #


def test_fail_on_new_only_requires_base(
    workspace: Path, capsys: CaptureFixture
) -> None:
    assert _check(UV, "--fail-on-new-only") == EXIT_USAGE
    assert "--fail-on-new-only requires --base" in capsys.readouterr().err


def test_fail_on_new_only_ignores_legacy_debt(
    workspace: Path, capsys: CaptureFixture
) -> None:
    legacy = ("--fail-on-slopsquat", "--max-risk-score", "0")
    assert _check(UV, *legacy) == EXIT_GATE_FAILED
    capsys.readouterr()
    assert _check(UV, "--base", UV, "--fail-on-new-only", *legacy) == EXIT_OK
    out = capsys.readouterr().out
    assert "Gate mode: new-only vs base (" in out
    assert "pre-existing CVEs/findings excluded" in out
    assert "new_risk" in out
    assert "Verdict: PASS" in out


def test_fail_on_new_only_fails_on_new_cve(
    workspace: Path, capsys: CaptureFixture
) -> None:
    base = _base_npm_lock(workspace / "base" / NPM)
    code = _check(NPM, "--base", str(base), "--fail-on-new-only")
    out = capsys.readouterr().out
    assert code == EXIT_GATE_FAILED
    assert HANDLEBARS_GHSA in out
    assert "Verdict: FAIL" in out


def test_fail_on_new_only_brief_explains_differential_mode(
    workspace: Path, capsys: CaptureFixture
) -> None:
    code = _check(UV, "--base", UV, "--fail-on-new-only", "--output", "brief")
    assert code == EXIT_OK
    brief = capsys.readouterr().out
    assert "_Differential gate (`--fail-on-new-only`)" in brief
    assert "<code>new_risk</code>" in brief


def test_base_may_be_a_check_json_snapshot(
    workspace: Path, capsys: CaptureFixture
) -> None:
    _write_ignore(workspace / DEFAULT_IGNORE_FILE, _entry(id="OLD", expires=PAST))
    assert _check(UV, "--as-of", AS_OF, "--output", "json") == EXIT_GATE_FAILED
    snapshot = workspace / "baseline.json"
    snapshot.write_text(capsys.readouterr().out, encoding="utf-8")
    (workspace / DEFAULT_IGNORE_FILE).unlink()
    code = _check(
        UV, "--base", str(snapshot), "--fail-on-new-only", "--fail-on-slopsquat"
    )
    out = capsys.readouterr().out
    assert code == EXIT_OK, out
    assert "Gate mode: new-only vs base" in out


def test_invalid_snapshot_base_is_a_usage_error(
    workspace: Path, capsys: CaptureFixture
) -> None:
    snapshot = workspace / "baseline.json"
    snapshot.write_text(
        json.dumps({"tool": {"name": "SupplyRadar"}, "analysis": {"nope": 1}}),
        encoding="utf-8",
    )
    assert _check(UV, "--base", str(snapshot), "--fail-on-new-only") == EXIT_USAGE
    assert "invalid SupplyRadar snapshot" in capsys.readouterr().err


@pytest.mark.parametrize(
    "content",
    [
        "version = 1\n",
        "[1, 2]",
        json.dumps({"tool": {"name": "Other"}, "analysis": {}}),
        json.dumps({"tool": {"name": "SupplyRadar"}}),
    ],
)
def test_baseline_snapshot_ignores_non_snapshot_inputs(content: str) -> None:
    assert baseline_snapshot(content, Path("base")) is None


def test_baseline_snapshot_drops_expired_suppression_alarms() -> None:
    analysis = _analysis("ai-slopsquatting-python")
    rules = parse_ignore_document([_entry(id="OLD", expires=PAST)], "ignore.yaml")
    audited = apply_suppressions(analysis, rules, AS_OF_INSTANT).audited
    assert any(f.category == "expired_suppression" for f in audited.findings)
    document = {
        "tool": {"name": "SupplyRadar"},
        "analysis": audited.model_dump(mode="json"),
    }
    snapshot = baseline_snapshot(json.dumps(document), Path("base.json"))
    assert snapshot is not None
    assert snapshot.findings == analysis.findings
    assert snapshot.vulnerabilities == analysis.vulnerabilities


def test_baseline_snapshot_rejects_invalid_analysis() -> None:
    document = {"tool": {"name": "SupplyRadar"}, "analysis": {"roots": 3}}
    with pytest.raises(CheckInputError, match="invalid SupplyRadar snapshot"):
        baseline_snapshot(json.dumps(document), Path("base.json"))


# --------------------------------------------------------------------------- #
# Exporters (direct)
# --------------------------------------------------------------------------- #


def test_sarif_without_suppressions_has_no_suppression_properties() -> None:
    run = to_sarif(_analysis("ai-slopsquatting-python"), UV)["runs"][0]
    assert "suppressed_count" not in run["properties"]
    assert all("suppressions" not in r for r in run["results"])


def test_sarif_marks_suppressed_findings() -> None:
    analysis = _analysis("ai-slopsquatting-python")
    rules = parse_ignore_document([_slop_entry()], "ignore.yaml")
    outcome = apply_suppressions(analysis, rules, AS_OF_INSTANT)
    run = to_sarif(outcome.audited, UV, None, outcome.report)["runs"][0]
    suppressed = [r for r in run["results"] if "suppressions" in r]
    assert len(suppressed) == 1
    (entry,) = suppressed[0]["suppressions"]
    assert entry["justification"] == "Internal package, verified owner."
    assert entry["properties"]["ruleId"] == "SR-SLOP"
    assert entry["properties"]["source"] == "ignore_file"
    assert entry["properties"]["origin"] == "ignore.yaml"
    assert "vexStatus" not in entry["properties"]


def test_sarif_labels_expired_suppression_results() -> None:
    analysis = _analysis("ai-slopsquatting-python")
    rules = parse_ignore_document([_entry(id="OLD", expires=PAST)], "ignore.yaml")
    outcome = apply_suppressions(analysis, rules, AS_OF_INSTANT)
    run = to_sarif(outcome.audited, UV, None, outcome.report)["runs"][0]
    assert run["properties"]["expired_suppression_count"] == 1
    rule_ids = {r["ruleId"] for r in run["results"]}
    assert any("expired_suppression" in rule_id for rule_id in rule_ids)


def test_brief_without_suppressions_omits_section() -> None:
    analysis = _analysis("ai-slopsquatting-python")
    brief = render_pr_brief(analysis, evaluate_gates(analysis, GateConfig()), UV)
    assert "### Risk Suppressions" not in brief
    assert "_Differential gate" not in brief


def test_brief_with_only_active_suppressions_has_no_expired_table() -> None:
    analysis = _analysis("ai-slopsquatting-python")
    rules = parse_ignore_document([_entry()], "ignore.yaml")
    outcome = apply_suppressions(analysis, rules, AS_OF_INSTANT)
    report = evaluate_gates(outcome.effective, GateConfig())
    brief = render_pr_brief(outcome.audited, report, UV, None, outcome.report)
    assert "### Risk Suppressions" in brief
    assert "Expired rule" not in brief
    assert "Suppressed items (audit trail)" in brief
