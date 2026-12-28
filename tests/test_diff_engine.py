"""Unit and HTTP tests for the structural base-vs-head supply-chain diff."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from supply_radar.api import MAX_DIFF_BODY_BYTES, get_snapshot_store
from supply_radar.engine.diff import (
    category_deltas,
    diff_analyses,
    node_key,
    package_views,
    risk_verdict,
    same_versions,
    version_direction,
)
from supply_radar.engine.models import InputFormat
from supply_radar.main import app
from supply_radar.persistence.store import SnapshotStore
from supply_radar.schemas import (
    AnalyzeResponse,
    DependencyNode,
    GraphSummary,
    LicenseBreakdown,
    SecurityFinding,
    VulnerabilityFinding,
)

ROOT = "pypi:app@1.0.0"

# --------------------------------------------------------------------------- #
# Builders
# --------------------------------------------------------------------------- #


def node(
    name: str,
    version: str | None = "1.0.0",
    *,
    depth: int = 1,
    license: str | None = "MIT",
    ecosystem: str = "pypi",
) -> DependencyNode:
    return DependencyNode(
        id=f"{ecosystem}:{name}@{version}",
        name=name,
        version=version,
        ecosystem=ecosystem,
        depth=depth,
        direct=depth == 1,
        fan_in=1,
        fan_out=0,
        transitive_reach=1,
        license=license,
        pinned=True,
    )


def vuln(
    advisory_id: str, package: str, version: str = "1.0.0"
) -> VulnerabilityFinding:
    return VulnerabilityFinding(
        advisory_id=advisory_id,
        aliases=("CVE-2099-0001",),
        severity="high",
        node_id=f"pypi:{package}@{version}",
        package_name=package,
        ecosystem="pypi",
        installed_version=version,
        fixed_version="9.9.9",
        recommended_pin="9.9.9",
        direct=False,
        reachability_paths=(),
        summary="test",
    )


def finding(category: str, package: str, version: str = "1.0.0") -> SecurityFinding:
    return SecurityFinding.model_validate(
        {
            "id": f"{category}:pypi:{package}@{version}",
            "category": category,
            "severity": "high",
            "signal": "test",
            "package": package,
            "ecosystem": "pypi",
            "title": "t",
            "evidence": (),
            "remediation": "r",
        }
    )


def analysis(
    nodes: list[DependencyNode],
    *,
    score: int = 10,
    unpinned: int = 0,
    vulns: tuple[VulnerabilityFinding, ...] = (),
    findings: tuple[SecurityFinding, ...] = (),
    breakdown: dict[str, int] | None = None,
) -> AnalyzeResponse:
    root = node("app", depth=0, license=None)
    all_nodes = (root, *nodes)
    summary = GraphSummary(
        total_nodes=len(all_nodes),
        total_edges=0,
        root_count=1,
        direct_count=sum(1 for n in nodes if n.direct),
        transitive_count=sum(1 for n in nodes if not n.direct),
        max_depth=max((n.depth for n in all_nodes), default=0),
        unpinned_count=unpinned,
        critical_hubs=(),
        blast_radius_score=score,
    )
    return AnalyzeResponse(
        input_format=InputFormat.UV_LOCK,
        filename="uv.lock",
        roots=(ROOT,),
        nodes=all_nodes,
        edges=(),
        summary=summary,
        warnings=(),
        findings=findings,
        license_breakdown=LicenseBreakdown.model_validate(breakdown or {}),
        vulnerabilities=vulns,
    )


# --------------------------------------------------------------------------- #
# Pure diff engine
# --------------------------------------------------------------------------- #


def test_identical_analyses_are_unchanged() -> None:
    side = analysis([node("requests"), node("idna", depth=2)])
    result = diff_analyses(side, side)
    assert result.added_packages == ()
    assert result.removed_packages == ()
    assert result.version_changes == ()
    assert result.license_drift.changes == ()
    assert result.blast_radius_delta.verdict == "unchanged"


def test_detects_added_transitive_and_direct_packages() -> None:
    base = analysis([node("requests")])
    head = analysis(
        [node("requests"), node("fastapi"), node("evil-transitive", depth=3)],
        score=25,
    )
    result = diff_analyses(base, head)
    assert [p.name for p in result.added_packages] == ["evil-transitive", "fastapi"]
    assert result.added_direct_count == 1
    assert result.added_transitive_count == 1
    assert result.added_packages[0].direct is False
    assert result.blast_radius_delta.score_delta == 15
    assert result.blast_radius_delta.total_nodes_delta == 2
    assert result.blast_radius_delta.verdict == "increased_risk"


def test_detects_removed_packages_and_version_upgrades() -> None:
    base = analysis([node("requests", "2.0.0"), node("legacy")], score=30, unpinned=2)
    head = analysis([node("requests", "2.32.3")], score=20)
    result = diff_analyses(base, head)
    assert [p.name for p in result.removed_packages] == ["legacy"]
    assert len(result.version_changes) == 1
    change = result.version_changes[0]
    assert change.base_versions == ("2.0.0",)
    assert change.head_versions == ("2.32.3",)
    assert result.blast_radius_delta.unpinned_delta == -2
    assert result.blast_radius_delta.verdict == "reduced_risk"


def test_introduced_and_resolved_vulnerabilities_by_stable_key() -> None:
    base = analysis(
        [node("lodash"), node("qs")],
        vulns=(vuln("GHSA-old", "qs"), vuln("GHSA-keep", "lodash")),
    )
    # lodash is bumped but still vulnerable to GHSA-keep: not "introduced".
    head = analysis(
        [node("lodash", "1.0.1"), node("qs")],
        vulns=(vuln("GHSA-keep", "lodash", "1.0.1"), vuln("GHSA-new", "lodash")),
    )
    result = diff_analyses(base, head)
    assert [v.advisory_id for v in result.introduced_vulnerabilities] == ["GHSA-new"]
    assert [v.advisory_id for v in result.resolved_vulnerabilities] == ["GHSA-old"]
    assert result.blast_radius_delta.verdict == "increased_risk"


def test_new_slopsquatting_and_typosquatting_findings() -> None:
    base = analysis([node("requests")], findings=(finding("license_risk", "gpl"),))
    head = analysis(
        [node("requests"), node("fastapi-jwt-helper"), node("reqeusts", depth=2)],
        findings=(
            finding("typosquatting", "reqeusts"),
            finding("ai_slopsquatting", "fastapi-jwt-helper"),
        ),
    )
    result = diff_analyses(base, head)
    categories = [f.category for f in result.introduced_findings]
    assert sorted(categories) == ["ai_slopsquatting", "typosquatting"]
    assert [f.category for f in result.resolved_findings] == ["license_risk"]


def test_only_resolved_findings_reduce_risk() -> None:
    base = analysis([node("x")], findings=(finding("mutable_reference", "x"),))
    head = analysis([node("x")])
    assert diff_analyses(base, head).blast_radius_delta.verdict == "reduced_risk"


def test_spdx_license_drift_and_added_non_permissive() -> None:
    base = analysis(
        [node("pymupdf", license="MIT"), node("stable", license="Apache-2.0")],
        breakdown={"total": 2, "permissive": 2},
    )
    head = analysis(
        [
            node("pymupdf", license="AGPL-3.0-only"),
            node("stable", license="Apache-2.0"),
            node("mystery", license=None, depth=2),
            node("permissive-new", license="BSD-3-Clause"),
        ],
        breakdown={"total": 4, "permissive": 2, "copyleft": 1, "unknown": 1},
    )
    drift = diff_analyses(base, head).license_drift
    by_name = {c.name: c for c in drift.changes}
    assert set(by_name) == {"pymupdf", "mystery"}
    changed = by_name["pymupdf"]
    assert changed.change == "changed"
    assert (changed.base_license, changed.head_license) == ("MIT", "AGPL-3.0-only")
    assert (changed.base_category, changed.head_category) == ("permissive", "copyleft")
    added = by_name["mystery"]
    assert added.change == "added_non_permissive"
    assert added.head_category == "unknown"
    assert added.base_category is None
    assert drift.category_deltas.copyleft == 1
    assert drift.category_deltas.total == 2
    assert drift.category_deltas.permissive == 0


def test_package_views_group_duplicate_versions_and_skip_roots() -> None:
    side = analysis([node("debug", "2.6.9"), node("debug", "3.2.7", depth=3)])
    views = package_views(side)
    assert list(views) == [("pypi", "debug")]
    view = views[("pypi", "debug")]
    assert view.versions == ("2.6.9", "3.2.7")
    assert view.direct is True
    assert view.license == "MIT"


def test_package_view_without_license_is_unknown() -> None:
    view = package_views(analysis([node("bare", None, license=None)]))[("pypi", "bare")]
    assert view.versions == ()
    assert view.license is None
    assert view.license_category == "unknown"


@pytest.mark.parametrize(
    ("score", "introduced", "resolved", "expected"),
    [
        (0, 0, 0, "unchanged"),
        (5, 0, 0, "increased_risk"),
        (-5, 0, 0, "reduced_risk"),
        (-5, 1, 3, "increased_risk"),
        (0, 0, 2, "reduced_risk"),
        (1, 0, 0, "increased_risk"),
        (-1, 0, 0, "reduced_risk"),
    ],
)
def test_risk_verdict(
    score: int, introduced: int, resolved: int, expected: str
) -> None:
    assert risk_verdict(score, introduced, resolved) == expected


def test_category_deltas() -> None:
    delta = category_deltas(
        LicenseBreakdown(total=3, permissive=3),
        LicenseBreakdown(total=2, permissive=1, weak_copyleft=1),
    )
    assert (delta.total, delta.permissive, delta.weak_copyleft) == (-1, -2, 1)


# --------------------------------------------------------------------------- #
# HTTP: POST /api/v1/diff
# --------------------------------------------------------------------------- #


def npm_lock(*, lodash: str = "4.17.21", minimist: bool = False) -> str:
    async_deps = {"lodash": "^4.17.14"}
    packages: dict[str, Any] = {
        "": {"name": "web", "version": "1.0.0", "dependencies": {"async": "^2.6.3"}},
        "node_modules/async": {
            "version": "2.6.4",
            "license": "MIT",
            "dependencies": async_deps,
        },
        "node_modules/lodash": {"version": lodash, "license": "MIT"},
    }
    if minimist:
        async_deps["minimist"] = "^1.2.5"
        packages["node_modules/minimist"] = {"version": "1.2.5", "license": "MIT"}
    return json.dumps(
        {"name": "web", "version": "1.0.0", "lockfileVersion": 3, "packages": packages}
    )


BASE_LOCK = npm_lock()
HEAD_LOCK = npm_lock(lodash="4.17.15", minimist=True)


@pytest.fixture()
def client(tmp_path: Path) -> Iterator[TestClient]:
    store = SnapshotStore(tmp_path / "diff.db")
    app.dependency_overrides[get_snapshot_store] = lambda: store
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()


def test_diff_inline_payloads_detects_transitive_and_cves(client: TestClient) -> None:
    response = client.post(
        "/api/v1/diff",
        json={
            "base": {"content": BASE_LOCK, "input_format": "package-lock.json"},
            "head": {"content": HEAD_LOCK, "input_format": "package-lock.json"},
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert [p["name"] for p in body["added_packages"]] == ["minimist"]
    assert body["added_transitive_count"] == 1
    assert body["added_direct_count"] == 0
    assert body["version_changes"][0]["name"] == "lodash"
    introduced = {v["package_name"] for v in body["introduced_vulnerabilities"]}
    assert {"lodash", "minimist"} <= introduced
    assert body["blast_radius_delta"]["verdict"] == "increased_risk"


def test_diff_between_stored_snapshots(client: TestClient) -> None:
    ids = [
        client.post(
            "/api/v1/snapshots", json={"content": lock, "ref_label": label}
        ).json()["snapshot"]["id"]
        for lock, label in ((BASE_LOCK, "main"), (HEAD_LOCK, "pr-7"))
    ]
    response = client.post(
        "/api/v1/diff", json={"base_snapshot_id": ids[0], "head_snapshot_id": ids[1]}
    )
    assert response.status_code == 200
    assert response.json()["added_transitive_count"] == 1


def test_diff_mixed_inline_and_snapshot(client: TestClient) -> None:
    created = client.post("/api/v1/snapshots", json={"content": BASE_LOCK})
    base_id = created.json()["snapshot"]["id"]
    response = client.post(
        "/api/v1/diff",
        json={"base_snapshot_id": base_id, "head": {"content": BASE_LOCK}},
    )
    assert response.status_code == 200
    assert response.json()["blast_radius_delta"]["verdict"] == "unchanged"


def test_diff_unknown_snapshot_is_404(client: TestClient) -> None:
    response = client.post(
        "/api/v1/diff",
        json={"base_snapshot_id": "missing", "head": {"content": BASE_LOCK}},
    )
    assert response.status_code == 404


@pytest.mark.parametrize(
    "payload",
    [
        {"head": {"content": "x"}},
        {
            "base": {"content": "x"},
            "base_snapshot_id": "abc",
            "head_snapshot_id": "def",
        },
    ],
)
def test_diff_requires_exactly_one_source_per_side(
    client: TestClient, payload: dict[str, Any]
) -> None:
    assert client.post("/api/v1/diff", json=payload).status_code == 422


def test_diff_malformed_inline_payload_is_400(client: TestClient) -> None:
    response = client.post(
        "/api/v1/diff",
        json={
            "base": {"content": "{not json", "input_format": "package-lock.json"},
            "head": {"content": BASE_LOCK},
        },
    )
    assert response.status_code == 400


def test_diff_body_size_guard_rejects_oversized_requests(client: TestClient) -> None:
    response = client.post(
        "/api/v1/diff",
        content=b"{}",
        headers={
            "content-type": "application/json",
            "content-length": str(MAX_DIFF_BODY_BYTES + 1),
        },
    )
    assert response.status_code == 413


def test_diff_exclusive_source_error_matches_validation_schema(
    client: TestClient,
) -> None:
    response = client.post("/api/v1/diff", json={"head_snapshot_id": "x"})
    assert response.status_code == 422
    (error,) = response.json()["detail"]
    assert error["loc"] == ["body", "base"]
    assert error["type"] == "value_error"
    assert error["msg"] == "Provide exactly one of 'base' or 'base_snapshot_id'."


# --------------------------------------------------------------------------- #
# Mutation-hardening edge cases (`make mutation`)
# --------------------------------------------------------------------------- #


def test_node_key_prefers_the_canonical_purl_over_the_name() -> None:
    aliased = node("alias").model_copy(update={"purl": "pkg:pypi/Real_Name@1.0.0"})
    assert node_key(aliased) == ("pypi", "real-name")


def test_unlisted_depth_zero_nodes_are_not_dependencies() -> None:
    side = analysis([node("orphan-root", depth=0), node("dep")])
    assert list(package_views(side)) == [("pypi", "dep")]


@pytest.mark.parametrize(
    ("ecosystem", "base", "head", "expected"),
    [
        ("pypi", ("1.0",), ("2.0",), "upgrade"),
        ("pypi", ("2.0",), ("1.0",), "downgrade"),
        ("pypi", ("1.0", "3.0"), ("0.5", "4.0"), "mixed"),
        ("pypi", ("1.0",), ("1.0.0",), "unknown"),
        ("pypi", ("not-a-version",), ("1.0",), "unknown"),
        ("pypi", ("1.0",), ("not-a-version",), "unknown"),
        ("pypi", ("1.0", "not-a-version"), ("2.0",), "unknown"),
        ("pypi", (), ("2.0",), "unknown"),
        ("npm", ("1.2.3",), ("1.10.0",), "upgrade"),
    ],
)
def test_version_direction(
    ecosystem: str, base: tuple[str, ...], head: tuple[str, ...], expected: str
) -> None:
    assert version_direction(ecosystem, base, head) == expected


@pytest.mark.parametrize(
    ("base", "head", "expected"),
    [
        (("1.0",), ("1.0.0",), True),
        (("1.0", "2"), ("2.0.0", "1"), True),
        (("1.0",), ("1.1",), False),
        (("not-a-version",), ("1.0",), False),
        (("1.0",), ("not-a-version",), False),
    ],
)
def test_same_versions_is_ecosystem_aware(
    base: tuple[str, ...], head: tuple[str, ...], expected: bool
) -> None:
    assert same_versions("pypi", base, head) is expected


def test_version_changes_carry_direction_and_skip_equivalent_versions() -> None:
    base = analysis([node("requests", "2.0"), node("idna", "3.0")])
    head = analysis([node("requests", "2.31.0"), node("idna", "3.0.0")])
    changes = diff_analyses(base, head).version_changes
    assert [(c.name, c.direction) for c in changes] == [("requests", "upgrade")]


def test_added_packages_carry_their_license() -> None:
    result = diff_analyses(analysis([]), analysis([node("new", license="MIT")]))
    assert result.added_packages[0].license == "MIT"
    assert result.added_packages[0].license_category == "permissive"


def test_same_category_spdx_change_is_still_reported() -> None:
    base = analysis([node("pkg", license="MIT")])
    head = analysis([node("pkg", license="Apache-2.0")])
    changes = diff_analyses(base, head).license_drift.changes
    assert [(c.base_license, c.head_license) for c in changes] == [
        ("MIT", "Apache-2.0")
    ]


def test_added_non_permissive_change_names_the_head_license() -> None:
    head = analysis([node("gpl-lib", license="GPL-3.0-only")])
    (change,) = diff_analyses(analysis([]), head).license_drift.changes
    assert (change.head_license, change.head_category) == ("GPL-3.0-only", "copyleft")


def test_new_vulnerability_and_finding_both_count_as_introduced() -> None:
    base = analysis([node("x")])
    head = analysis(
        [node("x")],
        vulns=(vuln("GHSA-new", "x"),),
        findings=(finding("typosquatting", "x"),),
    )
    assert diff_analyses(base, head).blast_radius_delta.verdict == "increased_risk"
