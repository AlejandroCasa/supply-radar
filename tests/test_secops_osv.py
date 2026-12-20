"""Unit and HTTP tests for the offline OSV matcher and reachability engine."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from supply_radar.engine.scenarios import get_scenario
from supply_radar.engine.service import scenario_detail
from supply_radar.main import app
from supply_radar.schemas import DependencyEdge, DependencyNode, VulnerabilityFinding
from supply_radar.secops import reachability as reachability_module
from supply_radar.secops.catalog import CatalogError
from supply_radar.secops.osv import (
    AdvisoryMatch,
    OsvAdvisory,
    advisory_database,
    advisory_severity,
    compile_affected,
    fixed_version,
    format_pin,
    match_vulnerabilities,
    normalize_package,
    osv_catalog,
    parse_osv_catalog,
    read_json,
    remediation_advice,
    safest_fix,
    sort_vulnerabilities,
)
from supply_radar.secops.reachability import ReachabilityGraph
from supply_radar.secops.versions import parse_version, pep440_key, semver_key

client = TestClient(app)
NPM_SCENARIO = "npm-transitive-pollution"
NPM_RANGE = [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]


# --------------------------------------------------------------------------- #
# Builders
# --------------------------------------------------------------------------- #


def make_advisory(
    advisory_id: str = "OSV-TEST-0001",
    *,
    ecosystem: str = "npm",
    name: str = "demo",
    events: list[dict[str, str]] | None = None,
    range_type: str = "SEMVER",
    versions: list[str] | None = None,
    severity: str | None = "HIGH",
    cvss_score: float | None = 7.5,
    **extra: Any,
) -> dict[str, Any]:
    """Build a raw OSV advisory record."""
    affected: dict[str, Any] = {"package": {"ecosystem": ecosystem, "name": name}}
    if events is not None:
        affected["ranges"] = [{"type": range_type, "events": events}]
    if versions is not None:
        affected["versions"] = versions
    record: dict[str, Any] = {
        "id": advisory_id,
        "aliases": ["CVE-2099-0001"],
        "summary": f"Test advisory for {name}",
        "affected": [affected],
        "references": [{"type": "WEB", "url": "https://example.invalid/adv"}],
        "database_specific": {"severity": severity, "cvss_score": cvss_score},
    }
    record.update(extra)
    return record


def write_catalog(tmp_path: Path, advisories: list[dict[str, Any]]) -> Path:
    path = tmp_path / "osv.json"
    payload = {"catalog_version": "test", "advisories": advisories}
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def make_node(
    name: str = "demo",
    version: str | None = "1.0.0",
    ecosystem: str = "npm",
    depth: int = 1,
    node_id: str | None = None,
) -> DependencyNode:
    return DependencyNode(
        id=node_id or f"{ecosystem}:{name}@{version}",
        name=name,
        version=version,
        ecosystem=ecosystem,
        depth=depth,
        direct=depth == 1,
        fan_in=1,
        fan_out=0,
        transitive_reach=1,
        pinned=version is not None,
    )


def match_single(
    tmp_path: Path, advisory: dict[str, Any], node: DependencyNode
) -> tuple[VulnerabilityFinding, ...]:
    """Match one node directly attached to a synthetic root."""
    path = write_catalog(tmp_path, [advisory])
    edges = (DependencyEdge(source="root", target=node.id),)
    return match_vulnerabilities([node], edges, ["root"], catalog_path=path)


def compiled(advisory: dict[str, Any]) -> Any:
    model = OsvAdvisory.model_validate(advisory)
    return compile_affected(model, model.affected[0])


# --------------------------------------------------------------------------- #
# Bundled catalog
# --------------------------------------------------------------------------- #


def test_bundled_catalog_is_valid_osv() -> None:
    catalog = osv_catalog()
    assert catalog.catalog_version
    ids = [advisory.id for advisory in catalog.advisories]
    assert len(ids) == len(set(ids))
    for advisory in catalog.advisories:
        assert advisory.aliases and advisory.aliases[0].startswith("CVE-")
        assert advisory.severity and advisory.references
        assert advisory.database_specific.cvss_score is not None


def test_bundled_catalog_covers_required_packages() -> None:
    database = advisory_database()
    required = {
        ("npm", "lodash"),
        ("npm", "minimist"),
        ("npm", "async"),
        ("npm", "axios"),
        ("npm", "jsonwebtoken"),
        ("npm", "express"),
        ("pypi", "requests"),
        ("pypi", "urllib3"),
        ("pypi", "jinja2"),
        ("pypi", "cryptography"),
        ("pypi", "pyyaml"),
        ("pypi", "starlette"),
        ("pypi", "fastapi"),
    }
    assert required <= set(database.index)
    assert database is advisory_database()


def test_bundled_catalog_aliases_include_scenario_cves() -> None:
    aliases = {alias for a in osv_catalog().advisories for alias in a.aliases}
    assert {"CVE-2020-8203", "CVE-2019-10744", "CVE-2021-44906"} <= aliases


# --------------------------------------------------------------------------- #
# Catalog validation
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "advisories",
    [
        [],
        [make_advisory(events=NPM_RANGE), make_advisory(events=NPM_RANGE)],
        [make_advisory(events=[{"introduced": "0", "fixed": "1.0.0"}])],
        [make_advisory(events=[{"introduced": "0"}, {"fixed": "not-a-version"}])],
        [make_advisory(events=None, versions=None)],
        [make_advisory(events=[{"introduced": "0"}], range_type="SVN")],
        [make_advisory(events=[{"introduced": "0"}], cvss_score=11.0)],
    ],
)
def test_invalid_catalog_rejected(advisories: list[dict[str, Any]]) -> None:
    with pytest.raises(CatalogError, match="Invalid OSV advisory catalog"):
        parse_osv_catalog({"catalog_version": "x", "advisories": advisories})


def test_unknown_osv_fields_are_ignored_for_forward_compatibility() -> None:
    record = make_advisory(
        events=[{"introduced": "0"}], details="Long text", credits=[{"name": "x"}]
    )
    catalog = parse_osv_catalog({"catalog_version": "x", "advisories": [record]})
    assert catalog.advisories[0].details == "Long text"


def test_unsupported_ecosystem_versions_are_not_validated() -> None:
    record = make_advisory(
        ecosystem="Go", events=[{"introduced": "0"}, {"fixed": "whatever"}]
    )
    catalog = parse_osv_catalog({"catalog_version": "x", "advisories": [record]})
    assert catalog.advisories[0].affected[0].package.ecosystem == "Go"


def test_read_json_errors(tmp_path: Path) -> None:
    with pytest.raises(CatalogError, match="Cannot read catalog"):
        read_json(tmp_path / "missing.json")
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    with pytest.raises(CatalogError, match="Cannot read catalog"):
        read_json(broken)


def test_custom_catalog_path_overrides_bundled(tmp_path: Path) -> None:
    advisory = make_advisory(
        "OSV-CUSTOM-1", name="lodash", events=[{"introduced": "0"}, {"fixed": "9.0.0"}]
    )
    node = make_node("lodash", "4.17.21")
    assert match_vulnerabilities([node], (), ()) == ()
    findings = match_single(tmp_path, advisory, node)
    assert [f.advisory_id for f in findings] == ["OSV-CUSTOM-1"]


# --------------------------------------------------------------------------- #
# Version parsing
# --------------------------------------------------------------------------- #


def test_semver_precedence_follows_spec() -> None:
    ordered = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
        "1.0.1",
        "1.10.0",
        "2.0.0",
    ]
    keys = [semver_key(version) for version in ordered]
    assert all(key is not None for key in keys)
    assert keys == sorted(keys)  # type: ignore[type-var]
    assert len(set(keys)) == len(keys)


@pytest.mark.parametrize(
    ("left", "right"),
    [
        ("v1.2.3", "1.2.3"),
        ("=1.2.3", "1.2.3"),
        ("1.2.3+build.5", "1.2.3"),
        (" 1.2 ", "1.2.0"),
        ("1", "1.0.0"),
        ("1.0.0-RC.1", "1.0.0-rc.1"),
    ],
)
def test_semver_normalization(left: str, right: str) -> None:
    assert semver_key(left) == semver_key(right)


@pytest.mark.parametrize("raw", ["latest", "^4.17.14", "1.2.3.4", "", "01.2.3", "x"])
def test_semver_unparseable(raw: str) -> None:
    assert semver_key(raw) is None


def test_pep440_ordering() -> None:
    ordered = [
        "0!0.9",
        "1.0.dev0",
        "1.0a1.dev1",
        "1.0a1",
        "1.0b1",
        "1.0rc1",
        "1.0",
        "1.0.post1.dev0",
        "1.0.post1",
        "1.1",
        "1!0.1",
    ]
    keys = [pep440_key(version) for version in ordered]
    assert all(key is not None for key in keys)
    assert keys == sorted(keys)  # type: ignore[type-var]


@pytest.mark.parametrize(
    ("left", "right"),
    [
        ("1.0", "1.0.0"),
        ("1.0-1", "1.0.post1"),
        ("1.0alpha1", "1.0a1"),
        ("1.0.C1", "1.0rc1"),
        ("1.0+local.7", "1.0"),
        ("V2.32.3", "2.32.3"),
    ],
)
def test_pep440_equivalence(left: str, right: str) -> None:
    assert pep440_key(left) == pep440_key(right)


@pytest.mark.parametrize("raw", ["latest", ">=2.0", "main", "1.0-beta-x"])
def test_pep440_unparseable(raw: str) -> None:
    assert pep440_key(raw) is None


def test_parse_version_dispatch() -> None:
    assert parse_version("PyPI", "2.0rc1") == pep440_key("2.0rc1")
    assert parse_version("npm", "v1.0.0") == semver_key("1.0.0")
    assert parse_version("deb", "1.0") is None
    assert parse_version("npm", None) is None
    assert parse_version("npm", "") is None


# --------------------------------------------------------------------------- #
# Range matching
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("version", "affected"),
    [
        ("0.9.9", False),
        ("1.0.0-rc.1", False),
        ("1.0.0", True),
        ("v1.9.9", True),
        ("2.0.0-rc.1", True),
        ("2.0.0", False),
        ("2.0.1", False),
        ("latest", False),
        (None, False),
    ],
)
def test_npm_introduced_inclusive_fixed_exclusive(
    tmp_path: Path, version: str | None, affected: bool
) -> None:
    advisory = make_advisory(events=NPM_RANGE)
    findings = match_single(tmp_path, advisory, make_node(version=version))
    assert bool(findings) is affected


@pytest.mark.parametrize(
    ("version", "affected"),
    [
        ("1.9.post1", True),
        ("2.0rc1", True),
        ("2.0.dev3", True),
        ("2.0", False),
        ("2.0.0", False),
        ("2.0.post1", False),
    ],
)
def test_pypi_prerelease_boundaries(
    tmp_path: Path, version: str, affected: bool
) -> None:
    advisory = make_advisory(
        ecosystem="PyPI",
        name="Demo_Pkg",
        range_type="ECOSYSTEM",
        events=[{"introduced": "0"}, {"fixed": "2.0"}],
    )
    node = make_node("demo.pkg", version, ecosystem="pypi")
    assert bool(match_single(tmp_path, advisory, node)) is affected


@pytest.mark.parametrize(
    ("version", "affected"),
    [("1.4.9", False), ("1.5.0", True), ("1.6.2", True), ("1.6.3", False)],
)
def test_last_affected_is_inclusive(
    tmp_path: Path, version: str, affected: bool
) -> None:
    advisory = make_advisory(
        events=[{"introduced": "1.5.0"}, {"last_affected": "1.6.2"}]
    )
    assert bool(match_single(tmp_path, advisory, make_node(version=version))) is (
        affected
    )


def test_multiple_ranges_and_limit_events(tmp_path: Path) -> None:
    advisory = make_advisory(
        events=[
            {"introduced": "0"},
            {"fixed": "0.2.4"},
            {"introduced": "1.0.0"},
            {"fixed": "1.2.6"},
            {"limit": "9.0.0"},
        ]
    )
    for version, affected in (("0.2.3", True), ("0.5.0", False), ("1.2.5", True)):
        findings = match_single(tmp_path, advisory, make_node(version=version))
        assert bool(findings) is affected
    (finding,) = match_single(tmp_path, advisory, make_node(version="1.2.5"))
    assert finding.fixed_version == "1.2.6"
    assert finding.recommended_pin == "demo@1.2.6"


def test_explicit_versions_list(tmp_path: Path) -> None:
    advisory = make_advisory(events=None, versions=["1.0.0", "v1.1.0"])
    assert match_single(tmp_path, advisory, make_node(version="1.1.0"))
    assert match_single(tmp_path, advisory, make_node(version="1.0.0"))
    assert not match_single(tmp_path, advisory, make_node(version="1.0.1"))


def test_unsupported_ecosystem_matches_only_explicit_versions(tmp_path: Path) -> None:
    advisory = make_advisory(
        ecosystem="Go",
        name="example.com/mod",
        range_type="SEMVER",
        events=[{"introduced": "0"}, {"fixed": "v1.5.0"}],
        versions=["v1.2.0"],
    )
    hit = make_node("example.com/mod", "v1.2.0", ecosystem="go")
    miss = make_node("example.com/mod", "v1.3.0", ecosystem="go")
    (finding,) = match_single(tmp_path, advisory, hit)
    assert finding.fixed_version is None
    assert finding.recommended_pin is None
    assert "No fixed release" in finding.remediation
    assert not match_single(tmp_path, advisory, miss)


def test_git_ranges_and_withdrawn_advisories_ignored(tmp_path: Path) -> None:
    git_only = make_advisory(
        "OSV-GIT", events=[{"introduced": "abc"}, {"fixed": "def"}], range_type="GIT"
    )
    withdrawn = make_advisory(
        "OSV-WD", events=NPM_RANGE, withdrawn="2024-01-01T00:00:00Z"
    )
    path = write_catalog(tmp_path, [git_only, withdrawn])
    node = make_node(version="1.5.0")
    assert match_vulnerabilities([node], (), (), catalog_path=path) == ()


def test_duplicate_affected_entries_yield_one_finding(tmp_path: Path) -> None:
    advisory = make_advisory(events=NPM_RANGE)
    advisory["affected"].append(advisory["affected"][0])
    findings = match_single(tmp_path, advisory, make_node(version="1.5.0"))
    assert len(findings) == 1


def test_pypi_name_normalization() -> None:
    assert normalize_package("PyPI", "PyYAML") == "pyyaml"
    assert normalize_package("pypi", "zope.interface") == "zope-interface"
    assert normalize_package("npm", "@Scope/Pkg_Name") == "@scope/pkg_name"
    database = advisory_database()
    assert database.lookup("pypi", "pyyaml") == database.lookup("PyPI", "PyYAML")
    assert database.lookup("pypi", "pyyaml")
    assert database.lookup("pypi", "Jinja2") == database.lookup("pypi", "jinja2")
    assert database.lookup("npm", "unknown-package") == ()


def test_fixed_version_selection() -> None:
    entry = compiled(
        make_advisory(
            events=[
                {"introduced": "0"},
                {"fixed": "1.26.19"},
                {"introduced": "2.0.0"},
                {"fixed": "2.2.2"},
            ]
        )
    )
    assert fixed_version(entry, "1.26.0") == "1.26.19"
    assert fixed_version(entry, "2.1.0") == "2.2.2"
    assert fixed_version(entry, "unparseable") == "2.2.2"
    assert fixed_version(entry, None) == "2.2.2"
    assert fixed_version(entry, "3.0.0") is None
    no_fix = compiled(make_advisory(events=[{"introduced": "0"}]))
    assert fixed_version(no_fix, "1.0.0") is None


# --------------------------------------------------------------------------- #
# Severity and remediation
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("label", "score", "expected"),
    [
        ("CRITICAL", None, "critical"),
        ("MODERATE", None, "medium"),
        ("low", 9.9, "low"),
        (None, 9.5, "critical"),
        (None, 7.0, "high"),
        ("unknown-label", 4.0, "medium"),
        (None, 0.5, "low"),
        (None, 0.0, "info"),
        (None, None, "medium"),
    ],
)
def test_advisory_severity(
    label: str | None, score: float | None, expected: str
) -> None:
    advisory = OsvAdvisory.model_validate(
        make_advisory(events=NPM_RANGE, severity=label, cvss_score=score)
    )
    assert advisory_severity(advisory) == expected


def test_format_pin_and_safest_fix() -> None:
    assert format_pin("npm", "lodash", "4.17.21") == "lodash@4.17.21"
    assert format_pin("PyPI", "requests", "2.32.4") == "requests==2.32.4"
    assert safest_fix("npm", ["4.17.19", "4.17.21", "4.17.12"]) == "4.17.21"
    assert safest_fix("pypi", ["2.32.0", "2.32.4", "2.31.0", "junk!"]) == "2.32.4"
    assert safest_fix("npm", []) is None
    assert safest_fix("deb", ["1.0"]) is None


def test_remediation_advice_mentions_pin_and_unpinned_versions() -> None:
    advisory = OsvAdvisory.model_validate(make_advisory(events=NPM_RANGE))
    node = make_node(version=None)
    text = remediation_advice(node, AdvisoryMatch(advisory, "2.0.0"), "demo@2.0.0")
    assert "an unpinned version" in text and "demo@2.0.0" in text
    text = remediation_advice(node, AdvisoryMatch(advisory, None), None)
    assert text.startswith("No fixed release")


def test_recommended_pin_clears_every_fixable_advisory(tmp_path: Path) -> None:
    advisories = [
        make_advisory("OSV-A", events=[{"introduced": "0"}, {"fixed": "1.2.0"}]),
        make_advisory("OSV-B", events=[{"introduced": "0"}, {"fixed": "1.5.0"}]),
        make_advisory("OSV-C", events=[{"introduced": "0"}]),
    ]
    path = write_catalog(tmp_path, advisories)
    node = make_node(version="1.0.0")
    edges = (DependencyEdge(source="root", target=node.id),)
    findings = match_vulnerabilities([node], edges, ["root"], catalog_path=path)
    pins = {f.advisory_id: (f.fixed_version, f.recommended_pin) for f in findings}
    assert pins == {
        "OSV-A": ("1.2.0", "demo@1.5.0"),
        "OSV-B": ("1.5.0", "demo@1.5.0"),
        "OSV-C": (None, None),
    }


# --------------------------------------------------------------------------- #
# Reachability
# --------------------------------------------------------------------------- #


def test_reachability_multi_path_sorted_and_bounded() -> None:
    edges = [
        ("app", "b"),
        ("app", "a"),
        ("a", "vuln"),
        ("b", "vuln"),
        ("a", "c"),
        ("c", "vuln"),
        ("tool", "c"),
    ]
    graph = ReachabilityGraph(["tool", "app"], edges)
    reach = graph.trace("vuln")
    assert reach.paths == (
        ("app", "a", "vuln"),
        ("app", "b", "vuln"),
        ("tool", "c", "vuln"),
        ("app", "a", "c", "vuln"),
    )
    assert reach.shortest_depth == 2
    assert reach.exposed_roots == ("app", "tool")
    bounded = graph.trace("vuln", max_paths=2)
    assert bounded.paths == (("app", "a", "vuln"), ("app", "b", "vuln"))
    assert graph.trace("vuln", max_paths=0).paths == ()


def test_reachability_is_cycle_safe() -> None:
    edges = [("root", "a"), ("a", "b"), ("b", "a"), ("b", "c"), ("c", "b")]
    reach = ReachabilityGraph(["root"], edges).trace("c")
    assert reach.paths == (("root", "a", "b", "c"),)
    for path in reach.paths:
        assert len(path) == len(set(path))


def test_reachability_unreachable_and_root_targets() -> None:
    graph = ReachabilityGraph(["root"], [("root", "a"), ("orphan", "b")])
    unreachable = graph.trace("b")
    assert unreachable.paths == ()
    assert unreachable.shortest_depth is None
    assert unreachable.exposed_roots == ()
    assert graph.trace("root").paths == (("root",),)
    assert graph.ancestors("b") == frozenset({"b", "orphan"})


def test_reachability_expansion_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(reachability_module, "MAX_EXPANSIONS", 1)
    reach = ReachabilityGraph(["r"], [("r", "a"), ("a", "z")]).trace("z")
    assert reach.paths == ()
    assert reach.exposed_roots == ("r",)


def test_unreachable_vulnerable_node_falls_back_to_graph_depth(
    tmp_path: Path,
) -> None:
    path = write_catalog(tmp_path, [make_advisory(events=NPM_RANGE)])
    node = make_node(version="1.5.0", depth=4)
    (finding,) = match_vulnerabilities([node], (), ["root"], catalog_path=path)
    assert finding.reachability_paths == ()
    assert finding.shortest_depth == 4


def test_roots_are_not_reported(tmp_path: Path) -> None:
    path = write_catalog(tmp_path, [make_advisory(events=NPM_RANGE)])
    root = make_node(version="1.5.0", depth=0)
    assert match_vulnerabilities([root], (), [root.id], catalog_path=path) == ()


def test_sort_vulnerabilities_order() -> None:
    base: dict[str, Any] = {
        "aliases": (),
        "cvss_score": None,
        "package_name": "p",
        "ecosystem": "npm",
        "installed_version": "1.0.0",
        "fixed_version": None,
        "recommended_pin": None,
        "direct": False,
        "reachability_paths": (),
        "summary": "s",
    }
    findings = [
        VulnerabilityFinding(
            advisory_id="B", severity="high", node_id="n1", shortest_depth=None, **base
        ),
        VulnerabilityFinding(
            advisory_id="C", severity="high", node_id="n1", shortest_depth=1, **base
        ),
        VulnerabilityFinding(
            advisory_id="A", severity="high", node_id="n2", shortest_depth=3, **base
        ),
        VulnerabilityFinding(
            advisory_id="Z", severity="critical", node_id="n3", shortest_depth=5, **base
        ),
        VulnerabilityFinding(
            advisory_id="A", severity="high", node_id="n1", shortest_depth=3, **base
        ),
    ]
    ordered = [(f.advisory_id, f.node_id) for f in sort_vulnerabilities(findings)]
    assert ordered == [("Z", "n3"), ("C", "n1"), ("A", "n1"), ("A", "n2"), ("B", "n1")]


# --------------------------------------------------------------------------- #
# Scenario and API integration
# --------------------------------------------------------------------------- #


def _scenario_vulnerabilities() -> tuple[VulnerabilityFinding, ...]:
    detail = scenario_detail(NPM_SCENARIO)
    assert detail is not None
    return detail.analysis.vulnerabilities


def test_npm_scenario_detects_lodash_and_minimist() -> None:
    vulns = _scenario_vulnerabilities()
    lodash = [v for v in vulns if v.package_name == "lodash"]
    minimist = [v for v in vulns if v.package_name == "minimist"]
    assert {v.installed_version for v in lodash} == {"4.17.15"}
    assert {v.recommended_pin for v in lodash} == {"lodash@4.17.21"}
    assert "CVE-2020-8203" in {a for v in lodash for a in v.aliases}
    assert "CVE-2019-10744" not in {a for v in lodash for a in v.aliases}
    lodash_paths = {path for v in lodash for path in v.reachability_paths}
    assert lodash_paths == {
        (
            "npm:checkout-web@3.2.0",
            "npm:portfinder@1.0.28",
            "npm:async@2.6.3",
            "npm:lodash@4.17.15",
        )
    }
    (critical,) = [v for v in minimist if v.advisory_id == "GHSA-xvch-5gv4-984h"]
    assert critical.aliases == ("CVE-2021-44906",)
    assert critical.severity == "critical"
    assert critical.fixed_version == "1.2.6"
    assert critical.recommended_pin == "minimist@1.2.6"
    assert critical.shortest_depth == 2
    assert critical.exposed_roots == ("npm:checkout-web@3.2.0",)
    assert critical.reachability_paths == (
        ("npm:checkout-web@3.2.0", "npm:handlebars@4.7.6", "npm:minimist@1.2.5"),
        (
            "npm:checkout-web@3.2.0",
            "npm:portfinder@1.0.28",
            "npm:mkdirp@0.5.5",
            "npm:minimist@1.2.5",
        ),
    )
    assert not critical.direct


def test_npm_scenario_vulnerabilities_are_sorted_and_deterministic() -> None:
    vulns = _scenario_vulnerabilities()
    assert vulns == sort_vulnerabilities(vulns)
    assert vulns[0].severity == "critical"
    scenario = get_scenario(NPM_SCENARIO)
    assert scenario is not None
    payload = {"content": scenario.content, "filename": scenario.filename}
    first = client.post("/api/v1/analyze", json=payload).json()["vulnerabilities"]
    second = client.post("/api/v1/analyze", json=payload).json()["vulnerabilities"]
    assert first == second
    assert [v["advisory_id"] for v in first] == [v.advisory_id for v in vulns]


def test_scenario_api_returns_vulnerabilities() -> None:
    response = client.get(f"/api/v1/scenarios/{NPM_SCENARIO}")
    assert response.status_code == 200
    vulns = response.json()["analysis"]["vulnerabilities"]
    pins = {v["package_name"]: v["recommended_pin"] for v in vulns}
    assert pins["lodash"] == "lodash@4.17.21"
    assert pins["minimist"] == "minimist@1.2.6"
    paths = [v["reachability_paths"] for v in vulns if v["package_name"] == "lodash"]
    assert paths[0][0][-1] == "npm:lodash@4.17.15"


def test_pypi_scenario_uses_pep440_pins() -> None:
    detail = scenario_detail("ai-slopsquatting-python")
    assert detail is not None
    pins = {v.recommended_pin for v in detail.analysis.vulnerabilities}
    assert pins
    assert all("==" in pin for pin in pins if pin)


def test_analyze_without_vulnerabilities_keeps_backward_compatible_shape() -> None:
    lockfile = {
        "name": "clean",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "clean", "version": "1.0.0"},
        },
    }
    response = client.post(
        "/api/v1/analyze",
        json={"content": json.dumps(lockfile), "filename": "package-lock.json"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["vulnerabilities"] == []
    assert {"findings", "license_breakdown", "summary"} <= set(body)
