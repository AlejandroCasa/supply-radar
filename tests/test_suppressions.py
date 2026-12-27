"""Offline unit tests for TTL-bound suppressions, OpenVEX, and the diff gate."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from supply_radar.engine.scenarios import get_scenario
from supply_radar.engine.service import analyze_content
from supply_radar.schemas import AnalyzeResponse
from supply_radar.secops import suppressions as suppressions_module
from supply_radar.secops.diff_gate import new_only_view
from supply_radar.secops.gates import (
    GateConfig,
    check_expired_suppressions,
    check_new_risk,
    check_risk_score,
    evaluate_gates,
)
from supply_radar.secops.openvex import is_openvex, parse_openvex
from supply_radar.secops.suppression_rules import (
    ProductMatcher,
    SuppressionError,
    SuppressionRule,
    normalize_as_of,
    normalize_name,
    parse_expires,
    product_from_purl,
)
from supply_radar.secops.suppressions import (
    apply_suppressions,
    expired_finding,
    load_suppression_file,
    load_suppressions,
    parse_ignore_document,
)

AS_OF = date(2027, 1, 15)
FUTURE = "2027-06-30"
PAST = "2026-12-31"
OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"
SLOP_FINDING = "ai_slopsquatting:pypi:fastapi-jwt-helper@0.3.1"


def _analysis(scenario_id: str) -> AnalyzeResponse:
    scenario = get_scenario(scenario_id)
    assert scenario is not None
    return analyze_content(scenario.content, scenario.input_format, scenario.filename)


@pytest.fixture(scope="module")
def uv_analysis() -> AnalyzeResponse:
    return _analysis("ai-slopsquatting-python")


@pytest.fixture(scope="module")
def npm_analysis() -> AnalyzeResponse:
    return _analysis("npm-transitive-pollution")


def _entry(**overrides: object) -> dict[str, object]:
    entry: dict[str, object] = {
        "vulnerability": "CVE-2025-54121",
        "justification": "Starlette multipart parsing is not exposed.",
        "expires": FUTURE,
    }
    entry.update(overrides)
    return {k: v for k, v in entry.items() if v is not None}


def _statement(**overrides: object) -> dict[str, object]:
    statement: dict[str, object] = {
        "vulnerability": {"name": "CVE-2021-23369"},
        "products": [{"@id": "pkg:npm/handlebars@4.7.6"}],
        "status": "not_affected",
        "justification": "vulnerable_code_not_in_execute_path",
        "impact_statement": "Templates are compiled at build time only.",
        "expires": FUTURE,
    }
    statement.update(overrides)
    return {k: v for k, v in statement.items() if v is not None}


def _vex(*statements: object, **document: object) -> dict[str, object]:
    return {
        "@context": OPENVEX_CONTEXT,
        "@id": "https://example.test/vex/1",
        "author": "SecOps",
        "timestamp": "2027-01-01T00:00:00Z",
        "version": 1,
        "statements": list(statements),
        **document,
    }


def _rule(**overrides: Any) -> SuppressionRule:
    values: dict[str, Any] = {
        "rule_id": "R1",
        "source": "ignore_file",
        "origin": "ignore.yaml",
        "justification": "accepted",
        "expires": datetime(2027, 7, 1, tzinfo=UTC),
    }
    values.update(overrides)
    return SuppressionRule(**values)


# --------------------------------------------------------------------------- #
# TTL / primitive parsing
# --------------------------------------------------------------------------- #


def test_date_expiry_is_valid_through_the_whole_utc_day() -> None:
    expires = parse_expires(date(2027, 3, 31), "w")
    assert expires == datetime(2027, 4, 1, tzinfo=UTC)
    assert parse_expires("2027-03-31", "w") == expires
    rule = _rule(expires=expires)
    assert rule.is_active(normalize_as_of(date(2027, 3, 31)))
    assert not rule.is_active(normalize_as_of(date(2027, 4, 1)))
    assert rule.expires_iso == "2027-04-01T00:00:00Z"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2027-03-31T12:00:00Z", datetime(2027, 3, 31, 12, tzinfo=UTC)),
        ("2027-03-31T12:00:00", datetime(2027, 3, 31, 12, tzinfo=UTC)),
        ("2027-03-31T14:00:00+02:00", datetime(2027, 3, 31, 12, tzinfo=UTC)),
        (datetime(2027, 3, 31, 12), datetime(2027, 3, 31, 12, tzinfo=UTC)),
    ],
)
def test_datetime_expiry_is_normalized_to_utc(
    value: object, expected: datetime
) -> None:
    assert parse_expires(value, "w") == expected


@pytest.mark.parametrize("value", [None, "", "  ", True, 20270331, []])
def test_missing_expires_fails_closed(value: object) -> None:
    with pytest.raises(SuppressionError, match="missing mandatory 'expires'"):
        parse_expires(value, "w")


@pytest.mark.parametrize("value", ["next-year", "2027-13-01", "2027/03/31 noon"])
def test_malformed_expires_fails_closed(value: str) -> None:
    with pytest.raises(SuppressionError, match="must be an ISO-8601"):
        parse_expires(value, "w")


def test_normalize_as_of_handles_dates_and_timezones() -> None:
    assert normalize_as_of(date(2027, 1, 1)) == datetime(2027, 1, 1, tzinfo=UTC)
    assert normalize_as_of(datetime(2027, 1, 1, 5)) == datetime(
        2027, 1, 1, 5, tzinfo=UTC
    )
    eastern = timezone(timedelta(hours=-5))
    assert normalize_as_of(datetime(2027, 1, 1, tzinfo=eastern)) == datetime(
        2027, 1, 1, 5, tzinfo=UTC
    )


def test_normalize_name_uses_pep503_for_pypi_only() -> None:
    assert normalize_name("Typing_Extensions", "pypi") == "typing-extensions"
    assert normalize_name("lodash.merge", "npm") == "lodash.merge"
    assert normalize_name("Foo", None) == "foo"


@pytest.mark.parametrize(
    ("purl", "expected"),
    [
        ("pkg:pypi/Jinja2@3.1.2", ProductMatcher("jinja2", "pypi", "3.1.2")),
        ("pkg:npm/%40babel/core@7.0.0", ProductMatcher("@babel/core", "npm", "7.0.0")),
        (
            "pkg:golang/github.com/x/net@v0.1.0?type=module#sub",
            ProductMatcher("github.com/x/net", "go", "v0.1.0"),
        ),
        # Namespaced like the CycloneDX ``group/name`` graph node it must match.
        (
            "pkg:maven/org.acme/widget",
            ProductMatcher("org.acme/widget", "maven", None),
        ),
        ("pkg:cargo/serde@1.0.0", ProductMatcher("serde", "cargo", "1.0.0")),
    ],
)
def test_product_from_purl(purl: str, expected: ProductMatcher) -> None:
    assert product_from_purl(purl, "w") == expected


@pytest.mark.parametrize("purl", ["npm/handlebars", "pkg:npm", "pkg:/x", "pkg:npm//"])
def test_invalid_purl_fails_closed(purl: str) -> None:
    with pytest.raises(SuppressionError, match="invalid package URL"):
        product_from_purl(purl, "w")


def test_product_matcher_requires_ecosystem_name_and_pinned_version() -> None:
    matcher = ProductMatcher.create("Typing_Extensions", "PyPI", "4.12.2")
    assert matcher.matches("typing-extensions", "pypi", "4.12.2")
    assert not matcher.matches("typing-extensions", "npm", "4.12.2")
    assert not matcher.matches("typing-extensions", "pypi", "4.12.3")
    assert not matcher.matches("typing-extensions", "pypi", None)
    assert not matcher.matches("other", "pypi", "4.12.2")
    assert ProductMatcher.create("x", None, None).matches("X", "cargo", None)


def test_rule_selectors() -> None:
    vuln_rule = _rule(vulnerabilities=("cve-2025-1",))
    assert vuln_rule.matches_vulnerability(("GHSA-1", "CVE-2025-1"))
    assert not vuln_rule.matches_finding("any", "typosquatting")
    finding_rule = _rule(finding="f:1", category="typosquatting")
    assert finding_rule.matches_finding("f:1", "typosquatting")
    assert not finding_rule.matches_finding("f:2", "typosquatting")
    assert not finding_rule.matches_finding("f:1", "license_risk")
    assert _rule(category="license_risk").exempts_licenses
    assert not _rule(category="license_risk", finding="f").exempts_licenses


# --------------------------------------------------------------------------- #
# .supply-radar-ignore.yaml
# --------------------------------------------------------------------------- #


def test_ignore_document_accepts_list_or_mapping() -> None:
    entry = _entry(id="SR-1", package="Starlette", ecosystem="PyPI", version=0.5)
    (rule,) = parse_ignore_document({"suppressions": [entry]}, "ignore.yaml")
    assert rule.rule_id == "SR-1"
    assert rule.source == "ignore_file"
    assert rule.vulnerabilities == ("CVE-2025-54121",)
    assert rule.products == (ProductMatcher("starlette", "pypi", "0.5"),)
    (numeric_id,) = parse_ignore_document([_entry(id=7)], "x.yaml")
    assert numeric_id.rule_id == "7"
    (unnamed,) = parse_ignore_document([_entry()], "x.yaml")
    assert unnamed.rule_id == "x.yaml#0"


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ({"rules": []}, "expected a list of suppressions"),
        ("just text", "expected a list of suppressions"),
        (["entry"], "must be a mapping"),
        ([_entry(expire=FUTURE)], "unknown key"),
        ([_entry(justification=None)], "missing mandatory 'justification'"),
        ([_entry(justification="   ")], "missing mandatory 'justification'"),
        ([_entry(justification=42)], "missing mandatory 'justification'"),
        ([_entry(expires=None)], "missing mandatory 'expires'"),
        ([_entry(expires="soon")], "must be an ISO-8601"),
        ([_entry(vulnerability=None)], "needs a 'vulnerability', 'finding'"),
        ([_entry(category="typosquatting")], "cannot be combined"),
        (
            [_entry(vulnerability=None, category="expired_suppression")],
            "cannot be suppressed",
        ),
        ([_entry(vulnerability=None, category="nope")], "cannot be suppressed"),
        ([_entry(ecosystem="pypi")], "need 'package'"),
        ([_entry(version="1.0")], "need 'package'"),
    ],
)
def test_ignore_document_fails_closed(document: object, message: str) -> None:
    with pytest.raises(SuppressionError, match=message):
        parse_ignore_document(document, "ignore.yaml")


# --------------------------------------------------------------------------- #
# OpenVEX
# --------------------------------------------------------------------------- #


def test_openvex_not_affected_and_fixed_statements_suppress() -> None:
    document = _vex(
        _statement(),
        _statement(
            **{"@id": "stmt-fixed"},
            status="fixed",
            justification=None,
            impact_statement=None,
            status_notes="Backported patch in vendored build.",
            vulnerability="CVE-2021-44906",
            products=[{"identifiers": {"purl": "pkg:npm/minimist"}}],
        ),
        _statement(status="affected"),
        _statement(status="under_investigation", justification=None),
    )
    first, second = parse_openvex(document, "vex.json")
    assert first.rule_id == "https://example.test/vex/1#0"
    assert first.source == "openvex"
    assert first.status == "not_affected"
    assert first.justification == (
        "vulnerable_code_not_in_execute_path: "
        "Templates are compiled at build time only."
    )
    assert first.products == (ProductMatcher("handlebars", "npm", "4.7.6"),)
    assert second.rule_id == "stmt-fixed"
    assert second.status == "fixed"
    assert second.vulnerabilities == ("CVE-2021-44906",)
    assert second.justification == "Backported patch in vendored build."


def test_openvex_aliases_and_document_level_expires() -> None:
    statement = _statement(
        vulnerability={"name": "GHSA-f2jv-r9rf-7988", "aliases": ["CVE-2021-23369"]},
        products=["pkg:npm/handlebars"],
        expires=None,
    )
    (rule,) = parse_openvex(_vex(statement, expires=PAST), "vex.json")
    assert rule.vulnerabilities == ("GHSA-f2jv-r9rf-7988", "CVE-2021-23369")
    assert rule.expires == datetime(2027, 1, 1, tzinfo=UTC)


@pytest.mark.parametrize(
    ("statement", "message"),
    [
        ("text", "must be a JSON object"),
        (_statement(status=None), "missing mandatory 'status'"),
        (_statement(status="wontfix"), "unknown OpenVEX status"),
        (_statement(justification=None), "requires an OpenVEX justification"),
        (_statement(justification="trust me"), "requires an OpenVEX justification"),
        (
            _statement(status="fixed", justification=None, impact_statement=None),
            "missing mandatory 'justification'",
        ),
        (_statement(expires=None), "missing mandatory 'expires'"),
        (_statement(expires="2027-02-30"), "must be an ISO-8601"),
        (_statement(products=None), "missing mandatory 'products'"),
        (_statement(products=[]), "missing mandatory 'products'"),
        (_statement(products=[42]), "must be a purl or object"),
        (_statement(products=[{"name": "x"}]), "missing mandatory 'products"),
        (_statement(products=["handlebars"]), "invalid package URL"),
        (_statement(vulnerability=None), "missing mandatory 'vulnerability'"),
        (_statement(vulnerability={"id": "x"}), "vulnerability.name"),
        (
            _statement(vulnerability={"name": "CVE-1", "aliases": "CVE-2"}),
            "must be a list",
        ),
    ],
)
def test_openvex_statement_fails_closed(statement: object, message: str) -> None:
    with pytest.raises(SuppressionError, match=message):
        parse_openvex(_vex(statement), "vex.json")


@pytest.mark.parametrize(
    "document",
    [
        {"statements": [_statement()]},
        {"@context": "https://example.test/ns", "statements": [_statement()]},
        [],
    ],
)
def test_openvex_requires_context(document: object) -> None:
    assert not is_openvex(document)
    with pytest.raises(SuppressionError, match="not an OpenVEX document"):
        parse_openvex(document, "vex.json")


def test_openvex_requires_statements() -> None:
    with pytest.raises(SuppressionError, match="'statements' must be non-empty"):
        parse_openvex(_vex(), "vex.json")


# --------------------------------------------------------------------------- #
# File loading
# --------------------------------------------------------------------------- #


def test_load_yaml_ignore_file_and_json_vex(tmp_path: Path) -> None:
    ignore = tmp_path / ".supply-radar-ignore.yaml"
    ignore.write_text(
        "suppressions:\n"
        "  - id: SR-1\n"
        f"    finding: {SLOP_FINDING}\n"
        "    justification: Internal package, verified owner.\n"
        "    expires: 2027-06-30\n",
        encoding="utf-8",
    )
    vex = tmp_path / "audit.vex.json"
    vex.write_text(json.dumps(_vex(_statement())), encoding="utf-8")
    ignore_json = tmp_path / "ignore.json"
    ignore_json.write_text(json.dumps([_entry(id="SR-2")]), encoding="utf-8")
    rules = load_suppressions([ignore, vex, ignore_json])
    assert [r.rule_id for r in rules] == [
        "SR-1",
        "https://example.test/vex/1#0",
        "SR-2",
    ]
    assert rules[0].expires == datetime(2027, 7, 1, tzinfo=UTC)
    assert rules[0].origin == ignore.as_posix()


def test_load_rejects_duplicate_ids(tmp_path: Path) -> None:
    path = tmp_path / "ignore.yaml"
    path.write_text(json.dumps([_entry(id="A"), _entry(id="A")]), encoding="utf-8")
    with pytest.raises(SuppressionError, match="duplicate suppression id 'A'"):
        load_suppressions([path])


def test_load_file_errors_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(SuppressionError, match="not found"):
        load_suppression_file(tmp_path / "missing.yaml")
    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("suppressions: [unclosed", encoding="utf-8")
    with pytest.raises(SuppressionError, match="cannot decode"):
        load_suppression_file(bad_yaml)
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not json", encoding="utf-8")
    with pytest.raises(SuppressionError, match="cannot decode"):
        load_suppression_file(bad_json)
    binary = tmp_path / "binary.yaml"
    binary.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(SuppressionError, match="cannot read"):
        load_suppression_file(binary)
    monkeypatch.setattr(suppressions_module, "MAX_SUPPRESSION_BYTES", 4)
    with pytest.raises(SuppressionError, match="exceeds 4 bytes"):
        load_suppression_file(bad_yaml)


# --------------------------------------------------------------------------- #
# Application
# --------------------------------------------------------------------------- #


def test_active_suppressions_are_traceable_and_removed_from_gating(
    uv_analysis: AnalyzeResponse,
) -> None:
    rules = parse_ignore_document(
        [
            _entry(id="CVE-ALIAS", package="starlette", ecosystem="pypi"),
            _entry(id="SLOP", vulnerability=None, finding=SLOP_FINDING),
            _entry(
                id="LIC",
                vulnerability=None,
                category="license_risk",
                package="pyjwt",
                version="2.9.0",
            ),
            _entry(id="UNUSED", vulnerability="CVE-0000-0000"),
        ],
        "ignore.yaml",
    )
    outcome = apply_suppressions(uv_analysis, rules, AS_OF)
    report = outcome.report
    assert report.as_of == "2027-01-15T00:00:00Z"
    assert report.origins == ("ignore.yaml",)
    assert (report.total_rules, report.active_rules) == (4, 4)
    assert report.expired == ()
    assert report.unused_rules == ("UNUSED",)
    by_rule = {(s.rule_id, s.target_kind): s for s in report.suppressed}
    cve = by_rule[("CVE-ALIAS", "vulnerability")]
    assert cve.target_id == "GHSA-2c2j-9gv5-cj73"
    assert cve.package == "starlette"
    assert cve.node_id == "pypi:starlette@0.41.2"
    assert cve.expires == "2027-07-01T00:00:00Z"
    assert by_rule[("SLOP", "finding")].target_id == SLOP_FINDING
    assert by_rule[("LIC", "finding")].target_id == "license_risk:pypi:pyjwt@2.9.0"
    assert by_rule[("LIC", "license")].node_id == "pypi:pyjwt@2.9.0"
    effective = outcome.effective
    assert [v.package_name for v in effective.vulnerabilities] == ["urllib3"]
    assert SLOP_FINDING not in {f.id for f in effective.findings}
    assert "pypi:pyjwt@2.9.0" not in {n.id for n in effective.nodes}
    # Reports keep every original item for auditability.
    assert outcome.audited.vulnerabilities == uv_analysis.vulnerabilities
    assert outcome.audited.findings == uv_analysis.findings


def test_version_pinned_rule_does_not_suppress_other_versions(
    uv_analysis: AnalyzeResponse,
) -> None:
    rules = parse_ignore_document(
        [
            _entry(package="starlette", version="0.40.0"),
            _entry(id="X", vulnerability=None, finding=SLOP_FINDING),
            _entry(
                id="Y",
                vulnerability=None,
                category="typosquatting",
                package="reqeusts",
                version="9.9.9",
            ),
        ],
        "ignore.yaml",
    )
    outcome = apply_suppressions(uv_analysis, rules, AS_OF)
    assert [s.rule_id for s in outcome.report.suppressed] == ["X"]
    assert outcome.report.unused_rules == ("ignore.yaml#0", "Y")


def test_expired_suppression_fails_closed(uv_analysis: AnalyzeResponse) -> None:
    rules = parse_ignore_document(
        [_entry(id="OLD", package="starlette", ecosystem="pypi", expires=PAST)],
        "ignore.yaml",
    )
    outcome = apply_suppressions(uv_analysis, rules, AS_OF)
    assert outcome.report.suppressed == ()
    assert outcome.report.active_rules == 0
    (expired,) = outcome.report.expired
    assert (expired.rule_id, expired.expires) == ("OLD", "2027-01-01T00:00:00Z")
    assert outcome.effective.vulnerabilities == uv_analysis.vulnerabilities
    for analysis in (outcome.audited, outcome.effective):
        (alarm,) = [f for f in analysis.findings if f.category == "expired_suppression"]
        assert alarm.id == "expired_suppression:OLD"
        assert alarm.severity == "high"
        assert (alarm.package, alarm.ecosystem) == ("starlette", "pypi")
    check = check_expired_suppressions(outcome.effective)
    assert not check.passed
    assert check.violations == (
        "Risk suppression 'OLD' expired on 2027-01-01T00:00:00Z",
    )


def test_expired_finding_without_products() -> None:
    finding = expired_finding(_rule(category="typosquatting"))
    assert (finding.package, finding.ecosystem) == ("*", "any")
    assert finding.evidence == (
        "Source: ignore_file (ignore.yaml)",
        "Justification: accepted",
    )


def test_ttl_boundary_is_deterministic(uv_analysis: AnalyzeResponse) -> None:
    rules = parse_ignore_document(
        [_entry(expires="2027-01-15T12:00:00Z")], "ignore.yaml"
    )
    before = apply_suppressions(uv_analysis, rules, datetime(2027, 1, 15, 11, 59))
    at = apply_suppressions(uv_analysis, rules, datetime(2027, 1, 15, 12, tzinfo=UTC))
    assert len(before.report.suppressed) == 1
    assert before.report.expired == ()
    assert at.report.suppressed == ()
    assert len(at.report.expired) == 1


def test_openvex_suppresses_npm_cve(npm_analysis: AnalyzeResponse) -> None:
    rules = parse_openvex(_vex(_statement()), "vex.json")
    outcome = apply_suppressions(npm_analysis, rules, AS_OF)
    (applied,) = outcome.report.suppressed
    assert applied.source == "openvex"
    assert applied.status == "not_affected"
    assert applied.target_id == "GHSA-f2jv-r9rf-7988"
    remaining = {v.package_name for v in outcome.effective.vulnerabilities}
    assert "handlebars" not in remaining


# --------------------------------------------------------------------------- #
# Gates and differential view
# --------------------------------------------------------------------------- #


def test_risk_score_gate_with_baseline(uv_analysis: AnalyzeResponse) -> None:
    score = uv_analysis.summary.blast_radius_score
    legacy = check_risk_score(uv_analysis, 10, baseline_score=score)
    assert legacy.passed
    assert legacy.threshold == f"<= 10 or <= baseline {score}"
    regressed = check_risk_score(uv_analysis, 10, baseline_score=score - 1)
    assert not regressed.passed
    assert regressed.violations == (
        f"Blast radius score {score} > 10 and regressed above baseline {score - 1}",
    )


def test_new_risk_gate_ignores_low_license_and_ttl_findings(
    uv_analysis: AnalyzeResponse,
) -> None:
    alarm = expired_finding(_rule())
    analysis = uv_analysis.model_copy(
        update={"findings": (*uv_analysis.findings, alarm)}
    )
    check = check_new_risk(analysis)
    assert not check.passed
    assert check.violations[:2] == (
        "GHSA-2c2j-9gv5-cj73 in starlette@0.41.2",
        "GHSA-pq67-6m6q-mj2v in urllib3@2.2.3",
    )
    assert [item.split(" ")[0] for item in check.violations[2:]] == [
        "reqeusts",
        "fastapi-jwt-helper",
    ]
    assert check.observed == "4"


def test_new_only_view_keeps_only_new_risk(npm_analysis: AnalyzeResponse) -> None:
    identical = new_only_view(npm_analysis, npm_analysis)
    assert identical.analysis.vulnerabilities == ()
    assert identical.analysis.findings == ()
    assert {n.depth for n in identical.analysis.nodes} == {0}
    assert identical.excluded == len(npm_analysis.vulnerabilities)
    base = npm_analysis.model_copy(
        update={
            "vulnerabilities": tuple(
                v for v in npm_analysis.vulnerabilities if v.package_name != "minimist"
            )
        }
    )
    view = new_only_view(npm_analysis, base)
    assert [v.package_name for v in view.analysis.vulnerabilities] == ["minimist"]
    assert view.baseline_score == npm_analysis.summary.blast_radius_score


def test_new_only_view_always_keeps_expired_suppressions(
    uv_analysis: AnalyzeResponse,
) -> None:
    alarm = expired_finding(_rule())
    head = uv_analysis.model_copy(update={"findings": (alarm,)})
    view = new_only_view(head, head)
    assert view.analysis.findings == (alarm,)


def test_evaluate_gates_new_only_mode(uv_analysis: AnalyzeResponse) -> None:
    config = GateConfig(
        max_risk_score=10,
        fail_on_slopsquat=True,
        deny_licenses=("unknown",),
        fail_on_new_only=True,
        enforce_suppression_ttl=True,
    )
    full = evaluate_gates(uv_analysis, config)
    assert full.mode == "full"
    assert not full.passed
    assert [c.name for c in full.checks] == [
        "max_risk_score",
        "fail_on_slopsquat",
        "deny_licenses",
        "expired_suppressions",
    ]
    legacy = evaluate_gates(uv_analysis, config, baseline=uv_analysis)
    assert legacy.mode == "new_only"
    assert legacy.passed, legacy.checks
    assert legacy.baseline_excluded == len(uv_analysis.vulnerabilities) + len(
        uv_analysis.findings
    )
    assert [c.name for c in legacy.checks] == [
        "max_risk_score",
        "fail_on_slopsquat",
        "deny_licenses",
        "new_risk",
        "expired_suppressions",
    ]
    base = uv_analysis.model_copy(
        update={
            "findings": tuple(f for f in uv_analysis.findings if f.id != SLOP_FINDING)
        }
    )
    regression = evaluate_gates(uv_analysis, config, baseline=base)
    failed = {c.name: c for c in regression.checks if not c.passed}
    assert set(failed) == {"fail_on_slopsquat", "new_risk"}
    (violation,) = failed["fail_on_slopsquat"].violations
    assert violation.startswith("fastapi-jwt-helper (ai_slopsquatting")
    # Without fail_on_new_only a baseline does not change gate semantics.
    plain = evaluate_gates(
        uv_analysis, GateConfig(fail_on_slopsquat=True), baseline=uv_analysis
    )
    assert plain.mode == "full"
    assert not plain.passed
