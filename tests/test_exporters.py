"""Tests for the SARIF 2.1.0 exporter and the Markdown + SVG PR brief."""

from __future__ import annotations

import json
import re
from typing import Any

import pytest

from supply_radar import __version__
from supply_radar.engine.diff import diff_analyses
from supply_radar.engine.scenarios import get_scenario
from supply_radar.engine.service import analyze_content
from supply_radar.exporters.brief import (
    BRIEF_MARKER,
    MAX_TABLE_ROWS,
    render_pr_brief,
    render_summary_svg,
    severity_counts,
)
from supply_radar.exporters.sarif import (
    FINGERPRINT_KEY,
    SARIF_SCHEMA,
    finding_rule_id,
    sarif_level,
    to_sarif,
    to_sarif_json,
)
from supply_radar.schemas import (
    AnalyzeResponse,
    GateCheck,
    GateReport,
    LicenseBreakdown,
    SecurityFinding,
    Severity,
    VulnerabilityFinding,
)

EMOJI = re.compile(r"[\U0001F300-\U0001FAFF☀-➿]")
# A live event-handler attribute needs a literal quote; escaped text cannot match.
EVENT_HANDLER = re.compile(r"\son[a-z]+\s*=\s*[\"']", re.IGNORECASE)
PASSING = GateReport(verdict="pass", passed=True, checks=())


def _analysis(scenario_id: str) -> AnalyzeResponse:
    scenario = get_scenario(scenario_id)
    assert scenario is not None
    return analyze_content(scenario.content, scenario.input_format, scenario.filename)


@pytest.fixture(scope="module")
def npm() -> AnalyzeResponse:
    return _analysis("npm-transitive-pollution")


@pytest.fixture(scope="module")
def slop() -> AnalyzeResponse:
    return _analysis("ai-slopsquatting-python")


@pytest.fixture(scope="module")
def sbom() -> AnalyzeResponse:
    return _analysis("unpinned-docker-copyleft")


def _run(log: dict[str, Any]) -> dict[str, Any]:
    runs = log["runs"]
    assert isinstance(runs, list) and len(runs) == 1
    run = runs[0]
    assert isinstance(run, dict)
    return run


def _vuln(**update: Any) -> VulnerabilityFinding:
    base = VulnerabilityFinding(
        advisory_id="GHSA-aaaa-bbbb-cccc",
        aliases=(),
        severity="high",
        cvss_score=None,
        node_id="pypi:demo@1.0.0",
        package_name="demo",
        ecosystem="pypi",
        installed_version="1.0.0",
        fixed_version=None,
        recommended_pin=None,
        direct=True,
        reachability_paths=(),
        summary="Demo flaw",
    )
    return base.model_copy(update=update)


def _with_vulns(
    analysis: AnalyzeResponse, vulns: tuple[VulnerabilityFinding, ...]
) -> AnalyzeResponse:
    return analysis.model_copy(update={"vulnerabilities": vulns, "findings": ()})


def _failing_report(violations: int = 0) -> GateReport:
    check = GateCheck(
        name="deny_licenses",
        passed=False,
        threshold="deny: unknown",
        observed=f"{violations} denied",
        violations=tuple(f"pkg-{i} | x" for i in range(violations)),
    )
    return GateReport(verdict="fail", passed=False, checks=(check,))


def _with_score(analysis: AnalyzeResponse, score: int) -> AnalyzeResponse:
    summary = analysis.summary.model_copy(update={"blast_radius_score": score})
    return analysis.model_copy(update={"summary": summary})


# --------------------------------------------------------------------------- #
# SARIF
# --------------------------------------------------------------------------- #


def test_sarif_top_level_schema_fields(npm: AnalyzeResponse) -> None:
    log = to_sarif(npm, "package-lock.json")
    assert log["version"] == "2.1.0"
    assert log["$schema"] == SARIF_SCHEMA
    assert SARIF_SCHEMA.endswith("sarif-schema-2.1.0.json")
    driver = _run(log)["tool"]["driver"]
    assert driver["name"] == "SupplyRadar"
    assert driver["semanticVersion"] == __version__
    assert isinstance(driver["rules"], list)


def test_sarif_results_reference_sorted_unique_rules(npm: AnalyzeResponse) -> None:
    run = _run(to_sarif(npm, "package-lock.json"))
    rule_ids = [rule["id"] for rule in run["tool"]["driver"]["rules"]]
    assert rule_ids == sorted(set(rule_ids))
    assert len(run["results"]) == len(npm.vulnerabilities) + len(npm.findings)
    for result in run["results"]:
        assert rule_ids[result["ruleIndex"]] == result["ruleId"]


def test_sarif_deduplicates_rules_by_rule_id(npm: AnalyzeResponse) -> None:
    first = npm.vulnerabilities[0]
    twin = first.model_copy(update={"node_id": "npm:twin@0.0.1"})
    run = _run(to_sarif(_with_vulns(npm, (first, twin)), "package-lock.json"))
    rule_ids = [rule["id"] for rule in run["tool"]["driver"]["rules"]]
    assert rule_ids == [first.advisory_id]
    assert len(run["results"]) == 2
    fingerprints = {r["partialFingerprints"][FINGERPRINT_KEY] for r in run["results"]}
    assert len(fingerprints) == 2


def test_sarif_deduplicates_finding_rules(slop: AnalyzeResponse) -> None:
    run = _run(to_sarif(slop, "uv.lock"))
    finding_rules = [
        rule
        for rule in run["tool"]["driver"]["rules"]
        if rule["id"].startswith("supply-radar/")
    ]
    assert len(finding_rules) < len(slop.findings)
    expected = {finding_rule_id(f) for f in slop.findings}
    assert {rule["id"] for rule in finding_rules} == expected


@pytest.mark.parametrize(
    ("severity", "level"),
    [
        ("critical", "error"),
        ("high", "error"),
        ("medium", "warning"),
        ("low", "note"),
        ("info", "note"),
    ],
)
def test_sarif_severity_mapping(
    npm: AnalyzeResponse, severity: Severity, level: str
) -> None:
    assert sarif_level(severity) == level
    run = _run(to_sarif(_with_vulns(npm, (_vuln(severity=severity),)), "a"))
    assert run["results"][0]["level"] == level
    assert run["tool"]["driver"]["rules"][0]["defaultConfiguration"]["level"] == level


def test_sarif_result_levels_follow_scenario_severity(npm: AnalyzeResponse) -> None:
    run = _run(to_sarif(npm, "package-lock.json"))
    by_rule = {r["ruleId"]: r["level"] for r in run["results"]}
    for item in npm.vulnerabilities:
        assert by_rule[item.advisory_id] == sarif_level(item.severity)
    assert {"error", "warning"} <= set(by_rule.values())


def test_sarif_cve_message_has_reachability_and_pin(npm: AnalyzeResponse) -> None:
    run = _run(to_sarif(npm, "package-lock.json"))
    lodash = next(r for r in run["results"] if r["ruleId"] == "GHSA-35jh-r3h4-6jhm")
    text = lodash["message"]["text"]
    assert "Reachable via npm:checkout-web@3.2.0 -> npm:portfinder@1.0.28" in text
    assert "(depth 3)" in text
    assert "Recommended pin: lodash@4.17.21." in text
    assert "transitive dependency lodash@4.17.15" in text
    props = lodash["properties"]
    assert props["ecosystem"] == "npm"
    assert props["package"] == "lodash"
    assert props["severity"] == "high"
    assert props["cvss_score"] == pytest.approx(7.2)
    assert props["direct"] is False
    assert props["recommended_pin"] == "lodash@4.17.21"
    rule = next(
        r for r in run["tool"]["driver"]["rules"] if r["id"] == "GHSA-35jh-r3h4-6jhm"
    )
    assert rule["properties"]["security-severity"] == "7.2"


def test_sarif_cve_multiple_paths_without_pin(npm: AnalyzeResponse) -> None:
    item = _vuln(
        reachability_paths=(("a", "b"), ("a", "c", "b")),
        shortest_depth=1,
        aliases=("CVE-2099-1",),
        references=("ftp://x", "https://osv.dev/x"),
    )
    run = _run(to_sarif(_with_vulns(npm, (item,)), "uv.lock"))
    text = run["results"][0]["message"]["text"]
    assert "(CVE-2099-1)" in text
    assert "Reachable via a -> b (depth 1); 1 more path(s)." in text
    assert "No fixed release is available yet" in text
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["helpUri"] == "https://osv.dev/x"
    assert rule["properties"]["security-severity"] == "8.0"
    assert "recommended_pin" not in run["results"][0]["properties"]


def test_sarif_cve_without_path(npm: AnalyzeResponse) -> None:
    bare = _vuln(installed_version=None, remediation="Upgrade now")
    run = _run(to_sarif(_with_vulns(npm, (bare,)), "uv.lock"))
    text = run["results"][0]["message"]["text"]
    assert "No reachability path" in text
    assert "demo@unknown" in text
    rule = run["tool"]["driver"]["rules"][0]
    assert "helpUri" not in rule
    assert rule["help"]["text"] == "Upgrade now"


def test_sarif_slopsquat_message_has_match_and_distance(slop: AnalyzeResponse) -> None:
    run = _run(to_sarif(slop, "uv.lock"))
    typo = next(
        r for r in run["results"] if r["properties"].get("category") == "typosquatting"
    )
    text = typo["message"]["text"]
    assert "Imitates trusted package 'requests' (distance 1)." in text
    assert "Remediation:" in text
    assert typo["properties"]["matched_package"] == "requests"
    assert typo["properties"]["distance"] == 1
    assert typo["properties"]["direct"] is True
    assert "cvss_score" not in typo["properties"]
    assert typo["level"] == "error"
    slopsquat = next(
        r
        for r in run["results"]
        if r["properties"].get("category") == "ai_slopsquatting"
    )
    assert "Imitates trusted package 'fastapi'." in slopsquat["message"]["text"]


def test_sarif_finding_without_node_uses_ecosystem_name(slop: AnalyzeResponse) -> None:
    finding = SecurityFinding(
        id="typosquatting:x",
        category="typosquatting",
        severity="medium",
        signal="edit_distance",
        package="x",
        ecosystem="pypi",
        title="Name check",
        evidence=("Evidence one",),
        remediation="Fix it",
    )
    analysis = slop.model_copy(update={"findings": (finding,), "vulnerabilities": ()})
    result = _run(to_sarif(analysis, "uv.lock"))["results"][0]
    logical = result["locations"][0]["logicalLocations"][0]
    assert logical["fullyQualifiedName"] == "pypi:x"
    assert "direct" not in result["properties"]
    assert result["message"]["text"] == (
        "Name check. [medium] Evidence one. Remediation: Fix it."
    )


def test_sarif_locations_use_posix_artifact_uri(sbom: AnalyzeResponse) -> None:
    run = _run(to_sarif(sbom, "deploy\\sbom\\ledger-worker.cdx.json"))
    expected = "deploy/sbom/ledger-worker.cdx.json"
    uris = {
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for r in run["results"]
    }
    assert uris == {expected}
    assert run["artifacts"][0]["location"]["uri"] == expected
    assert all("baselineState" not in r for r in run["results"])
    assert "diff_verdict" not in run["properties"]


def test_sarif_marks_baseline_state_with_diff(npm: AnalyzeResponse) -> None:
    base = npm.model_copy(update={"vulnerabilities": npm.vulnerabilities[1:]})
    run = _run(to_sarif(npm, "package-lock.json", diff_analyses(base, npm)))
    states = {r["ruleId"]: r["baselineState"] for r in run["results"]}
    assert states[npm.vulnerabilities[0].advisory_id] == "new"
    assert states[npm.vulnerabilities[1].advisory_id] == "unchanged"
    assert run["properties"]["diff_verdict"] == "increased_risk"
    assert run["properties"]["score_delta"] == 0


def test_sarif_marks_new_findings_with_diff(slop: AnalyzeResponse) -> None:
    base = slop.model_copy(update={"findings": slop.findings[1:]})
    run = _run(to_sarif(slop, "uv.lock", diff_analyses(base, slop)))
    states = [r["baselineState"] for r in run["results"]]
    assert states.count("new") == 1


def test_sarif_json_is_deterministic(npm: AnalyzeResponse) -> None:
    first = to_sarif_json(npm, "package-lock.json")
    assert first == to_sarif_json(npm, "package-lock.json")
    assert first.endswith("\n")
    assert json.loads(first)["version"] == "2.1.0"


# --------------------------------------------------------------------------- #
# PR brief
# --------------------------------------------------------------------------- #


def test_brief_has_header_summary_and_collapsible_sections(
    npm: AnalyzeResponse,
) -> None:
    brief = render_pr_brief(npm, PASSING, "package-lock.json")
    assert brief.startswith(BRIEF_MARKER)
    assert "**Verdict: PASS** - all configured CI gates passed" in brief
    for label in (
        "| Verdict | **PASS** |",
        "| Blast Radius Score | 42 / 100 |",
        "| Total / Direct / Transitive Nodes |",
        f"| CVEs | {len(npm.vulnerabilities)} |",
        "| Security Findings | 0 |",
        "| Unpinned Count |",
    ):
        assert label in brief
    assert brief.count("<details>") == 3
    assert brief.count("</details>") == 3
    assert "<summary>Vulnerability &amp; Reachability Paths (9)</summary>" in brief
    assert "<summary>SPDX License Breakdown</summary>" in brief
    assert "PR Diff" not in brief
    assert "_No CI gates configured; reporting only._" in brief


def test_brief_vulnerability_rows_include_paths_and_pins(npm: AnalyzeResponse) -> None:
    brief = render_pr_brief(npm, PASSING, "package-lock.json")
    assert "<code>GHSA-35jh-r3h4-6jhm</code>" in brief
    assert "CVE-" in brief
    assert (
        "<code>npm:checkout-web&#64;3.2.0 -&gt; npm:portfinder&#64;1.0.28 -&gt; "
        "npm:async&#64;2.6.3 -&gt; npm:lodash&#64;4.17.15</code>"
    ) in brief
    assert "<code>lodash&#64;4.17.21</code>" in brief
    assert "_No supply-chain risk findings._" in brief


def test_brief_vulnerability_row_without_path_pin_or_cvss(
    npm: AnalyzeResponse,
) -> None:
    brief = render_pr_brief(_with_vulns(npm, (_vuln(),)), PASSING, "uv.lock")
    assert (
        "| <code>GHSA-aaaa-bbbb-cccc</code> | - | high | - | "
        "<code>demo&#64;1.0.0</code> | - | - | - |"
    ) in brief


def test_brief_findings_section(slop: AnalyzeResponse) -> None:
    brief = render_pr_brief(slop, PASSING, "uv.lock")
    assert "Slopsquatting, Typosquatting, Mutable References &amp; License" in brief
    assert "imitates <code>requests</code>, distance 1" in brief
    assert "_No advisories matched the offline OSV catalog._" not in brief
    empty = _with_vulns(slop, ())
    assert "_No advisories matched the offline OSV catalog._" in render_pr_brief(
        empty, PASSING, "uv.lock"
    )


def test_brief_has_no_emojis_and_is_ascii(
    npm: AnalyzeResponse, slop: AnalyzeResponse, sbom: AnalyzeResponse
) -> None:
    for analysis in (npm, slop, sbom):
        brief = render_pr_brief(analysis, _failing_report(3), "x.lock")
        assert not EMOJI.search(brief)
        assert brief.isascii()


def test_brief_svg_is_static_and_escaped(npm: AnalyzeResponse) -> None:
    hostile = '<script>alert("x")</script>" onload="evil()'
    svg = render_summary_svg(npm, PASSING, hostile)
    assert svg.startswith('<svg xmlns="http://www.w3.org/2000/svg"')
    assert svg.endswith("</svg>")
    assert "<script" not in svg.lower()
    assert not EVENT_HANDLER.search(svg)
    assert "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;" in svg
    assert "\n\n" not in svg
    assert 'role="img"' in svg
    brief = render_pr_brief(npm, PASSING, hostile)
    assert "<script" not in brief.lower()
    assert not EVENT_HANDLER.search(brief)


def test_brief_svg_reflects_verdict_and_score(npm: AnalyzeResponse) -> None:
    passing = render_summary_svg(npm, PASSING, "a")
    failing = render_summary_svg(npm, _failing_report(), "a")
    assert ">PASS</text>" in passing
    assert ">FAIL</text>" in failing
    high = render_summary_svg(_with_score(npm, 85), PASSING, "a")
    low = render_summary_svg(_with_score(npm, 5), PASSING, "a")
    mid = render_summary_svg(npm, PASSING, "a")
    assert ">85 / 100</text>" in high
    assert 'width="252" height="8" rx="2" fill="#cf222e"' in high
    assert 'width="15" height="8" rx="2" fill="#1a7f37"' in low
    assert 'width="124" height="8" rx="2" fill="#bf8700"' in mid


def test_severity_counts_combine_vulnerabilities_and_findings(
    npm: AnalyzeResponse, sbom: AnalyzeResponse
) -> None:
    assert severity_counts(npm) == {
        "critical": 2,
        "high": 5,
        "medium": 2,
        "low": 0,
        "info": 0,
    }
    assert sum(severity_counts(sbom).values()) == len(sbom.findings)


def test_brief_escapes_markdown_cells_and_mentions(slop: AnalyzeResponse) -> None:
    finding = slop.findings[0].model_copy(
        update={"package": "@evil/pkg|x", "remediation": "Use <b>this</b>\nnow"}
    )
    analysis = slop.model_copy(update={"findings": (finding,)})
    brief = render_pr_brief(analysis, PASSING, "uv.lock")
    assert "<code>&#64;evil/pkg&#124;x</code>" in brief
    assert "Use &lt;b&gt;this&lt;/b&gt; now" in brief
    assert "@evil" not in brief


def test_brief_failing_gates_and_truncation(slop: AnalyzeResponse) -> None:
    many = slop.model_copy(update={"findings": slop.findings * 3})
    brief = render_pr_brief(many, _failing_report(8), "uv.lock")
    assert "**Verdict: FAIL** - one or more CI gates failed" in brief
    assert "| <code>deny_licenses</code> | **FAIL** |" in brief
    assert "; +3 more" in brief
    assert "pkg-0 &#124; x" in brief
    hidden = len(many.findings) - MAX_TABLE_ROWS
    assert f"_{hidden} more row(s) omitted; see the SARIF report._" in brief


def test_brief_license_breakdown(sbom: AnalyzeResponse) -> None:
    brief = render_pr_brief(sbom, PASSING, "bom.json")
    assert "| Strong copyleft | 3 | 33.3% |" in brief
    assert "| **Total** | 9 | 100.0% |" in brief
    assert "_SPDX catalog 2026.12.16._" in brief
    empty = sbom.model_copy(update={"license_breakdown": LicenseBreakdown()})
    empty_brief = render_pr_brief(empty, PASSING, "bom.json")
    assert "| Permissive | 0 | 0.0% |" in empty_brief
    assert "_SPDX catalog n/a._" in empty_brief


def test_brief_with_diff_section(npm: AnalyzeResponse, sbom: AnalyzeResponse) -> None:
    diff = diff_analyses(sbom, npm)
    brief = render_pr_brief(npm, PASSING, "package-lock.json", diff)
    assert brief.count("<details>") == 4
    assert "<summary>PR Diff vs Base (increased_risk)</summary>" in brief
    assert "| Risk verdict | **increased_risk** |" in brief
    assert "| Blast Radius Score | 39 -> 42 (+3) |" in brief
    assert "#### Added packages" in brief
    assert "#### Newly introduced CVEs" in brief
    assert "| Newly introduced CVEs | 9 |" in brief
    assert "| Added direct / transitive packages |" in brief


def test_brief_diff_license_drift_and_findings(
    npm: AnalyzeResponse, sbom: AnalyzeResponse
) -> None:
    diff = diff_analyses(npm, sbom)
    brief = render_pr_brief(sbom, PASSING, "bom.json", diff)
    assert "#### License drift" in brief
    assert "added_non_permissive" in brief
    assert "#### Newly introduced findings" in brief
    assert "#### Newly introduced CVEs" not in brief
    assert not EMOJI.search(brief)


def test_brief_diff_without_changes_omits_subsections(npm: AnalyzeResponse) -> None:
    brief = render_pr_brief(npm, PASSING, "package-lock.json", diff_analyses(npm, npm))
    assert "<summary>PR Diff vs Base (unchanged)</summary>" in brief
    assert "####" not in brief


def test_brief_is_deterministic(slop: AnalyzeResponse) -> None:
    first = render_pr_brief(slop, PASSING, "uv.lock")
    assert first == render_pr_brief(slop, PASSING, "uv.lock")
    assert first.endswith("\n")
