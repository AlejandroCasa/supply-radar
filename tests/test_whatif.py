"""Unit and HTTP tests for the deterministic What-If remediation simulator."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from supply_radar.api import MAX_BODY_BYTES
from supply_radar.engine.service import analyze_content, scenario_detail
from supply_radar.engine.whatif import (
    APPLIERS,
    DIGEST_LABEL,
    PERMISSIVE_LICENSE,
    analysis_metrics,
    finding_option,
    fix_option,
    metrics_delta,
    option_id,
    remediation_options,
    select_options,
    simulate_whatif,
    simulated_digest,
)
from supply_radar.main import app
from supply_radar.schemas import (
    AnalyzeResponse,
    DependencyNode,
    RemediationOption,
    RemediationToggle,
    SecurityFinding,
    VulnerabilityFinding,
    WhatIfMetrics,
)
from supply_radar.secops.slopsquatting import mutable_reference_finding

NPM = "npm-transitive-pollution"
PYTHON = "ai-slopsquatting-python"
DOCKER = "unpinned-docker-copyleft"
LODASH = "npm:lodash@4.17.15"
PYTHON_IMAGE = "pkg:docker/library/python@latest"
BASH = "pkg:deb/debian/bash@5.2.15-2"


def scenario(scenario_id: str) -> AnalyzeResponse:
    detail = scenario_detail(scenario_id)
    assert detail is not None
    return detail.analysis


def toggles(*options: RemediationOption) -> list[RemediationToggle]:
    return [RemediationToggle(action=o.action, node_id=o.node_id) for o in options]


def node(
    *, version: str | None = "1.0.0", tag: str | None = None, pinned: bool = True
) -> DependencyNode:
    return DependencyNode(
        id="pkg:docker/library/python",
        name="python",
        version=version,
        ecosystem="docker",
        depth=1,
        direct=True,
        fan_in=1,
        fan_out=0,
        transitive_reach=1,
        pinned=pinned,
        tag=tag,
    )


def vuln(
    *, fixed: str | None, ecosystem: str = "pypi", advisory: str = "GHSA-1"
) -> VulnerabilityFinding:
    return VulnerabilityFinding(
        advisory_id=advisory,
        aliases=(),
        severity="high",
        node_id="pypi:demo@1.0.0",
        package_name="demo",
        ecosystem=ecosystem,
        installed_version="1.0.0",
        fixed_version=fixed,
        recommended_pin=None,
        direct=True,
        reachability_paths=(),
        summary="demo",
    )


def finding(category: str, node_id: str | None) -> SecurityFinding:
    return SecurityFinding.model_validate(
        {
            "id": f"{category}:{node_id}",
            "category": category,
            "severity": "medium",
            "signal": "test",
            "package": "python",
            "ecosystem": "docker",
            "node_id": node_id,
            "title": "t",
            "evidence": (),
            "remediation": "r",
            "license_category": "copyleft",
        }
    )


def remediation_option(action: str, target: DependencyNode) -> RemediationOption:
    return RemediationOption.model_validate(
        {
            "id": f"{action}:{target.id}",
            "action": action,
            "node_id": target.id,
            "package": target.name,
            "ecosystem": target.ecosystem,
            "title": "t",
            "before": "b",
            "after": DIGEST_LABEL,
            "clears": (),
        }
    )


# --------------------------------------------------------------------------- #
# Option discovery
# --------------------------------------------------------------------------- #


def test_vulnerable_nodes_get_fixed_version_pins() -> None:
    options = remediation_options(scenario(NPM))
    assert {o.action for o in options} == {"pin_fixed_version"}
    assert [o.id for o in options] == sorted(o.id for o in options)
    lodash = next(o for o in options if o.node_id == LODASH)
    # Three lodash advisories collapse into one pin clearing all of them.
    assert (lodash.before, lodash.after) == ("4.17.15", "4.17.21")
    assert len(lodash.clears) == 3
    assert lodash.id == option_id("pin_fixed_version", LODASH)


def test_copyleft_and_mutable_findings_get_options() -> None:
    options = {o.id: o for o in remediation_options(scenario(DOCKER))}
    digest = options[option_id("pin_digest", PYTHON_IMAGE)]
    assert (digest.before, digest.after) == ("latest", DIGEST_LABEL)
    relicense = options[option_id("relicense_permissive", BASH)]
    assert relicense.after == PERMISSIVE_LICENSE
    assert relicense.clears == (f"license_risk:{BASH}",)
    # Unknown / missing licenses are not "swappable" copyleft findings.
    unknown = "pkg:github/acme/ledger-rules@main"
    assert option_id("relicense_permissive", unknown) not in options


def test_slopsquat_and_unknown_license_findings_have_no_option() -> None:
    options = remediation_options(scenario(PYTHON))
    assert {o.action for o in options} == {"pin_fixed_version"}
    assert len(options) == 2


def test_fix_option_requires_a_parseable_fixed_release() -> None:
    assert fix_option("n", [vuln(fixed=None)]) is None
    assert fix_option("n", [vuln(fixed="1.2.0", ecosystem="no-such-eco")]) is None
    option = fix_option(
        "n", [vuln(fixed="1.2.0"), vuln(fixed="1.10.0", advisory="GHSA-2")]
    )
    assert option is not None
    assert option.after == "1.10.0"
    assert option.clears == ("GHSA-1", "GHSA-2")


def test_finding_option_ignores_unknown_nodes_and_other_categories() -> None:
    nodes = {node().id: node()}
    assert finding_option(finding("mutable_reference", None), nodes) is None
    assert finding_option(finding("mutable_reference", "missing"), nodes) is None
    assert finding_option(finding("typosquatting", node().id), nodes) is None
    option = finding_option(finding("license_risk", node().id), nodes)
    assert option is not None
    assert option.before == "none"


# --------------------------------------------------------------------------- #
# Application
# --------------------------------------------------------------------------- #


def test_pin_digest_replaces_mutable_version_with_digest() -> None:
    mutable = node(version="latest", tag="latest", pinned=False)
    assert mutable_reference_finding(mutable) is not None
    pinned = APPLIERS["pin_digest"](mutable, remediation_option("pin_digest", mutable))
    assert pinned.version == simulated_digest(mutable.id)
    assert pinned.tag is None
    assert pinned.pinned
    assert mutable_reference_finding(pinned) is None


def test_pin_digest_keeps_exact_versions() -> None:
    tagged = node(version="3.12.7", tag="3.12.7", pinned=False)
    pinned = APPLIERS["pin_digest"](tagged, remediation_option("pin_digest", tagged))
    assert (pinned.version, pinned.tag, pinned.pinned) == ("3.12.7", None, True)
    assert mutable_reference_finding(pinned) is None


def test_simulated_digest_is_deterministic() -> None:
    assert simulated_digest("a") == simulated_digest("a")
    assert simulated_digest("a") != simulated_digest("b")
    assert simulated_digest("a").startswith("sha256:")
    assert len(simulated_digest("a")) == len("sha256:") + 64


def test_select_options_dedupes_sorts_and_reports_unknown() -> None:
    options = remediation_options(scenario(NPM))
    chosen = [options[-1], options[0], options[-1]]
    bogus = RemediationToggle(action="pin_digest", node_id=LODASH)
    applied, skipped = select_options(options, [*toggles(*chosen), bogus])
    assert [o.id for o in applied] == sorted({options[0].id, options[-1].id})
    assert skipped == (f"No 'pin_digest' remediation for '{LODASH}'.",)


# --------------------------------------------------------------------------- #
# Simulation and delta math
# --------------------------------------------------------------------------- #


def test_no_toggles_returns_unchanged_baseline() -> None:
    analysis = scenario(NPM)
    result = simulate_whatif(analysis, [])
    assert result.applied == ()
    assert result.analysis == analysis
    assert result.simulated == result.baseline
    assert set(result.delta.model_dump().values()) == {0}


def test_pinning_one_package_clears_exactly_its_cves() -> None:
    analysis = scenario(NPM)
    lodash = next(o for o in remediation_options(analysis) if o.node_id == LODASH)
    result = simulate_whatif(analysis, toggles(lodash))
    assert result.baseline.reachable_cves == 9
    assert result.simulated.reachable_cves == 6
    assert result.delta.reachable_cves == -3
    assert result.delta.total_cves == -3
    assert result.remediated_node_ids == (LODASH,)
    remediated = next(n for n in result.analysis.nodes if n.id == LODASH)
    assert remediated.version == "4.17.21"
    assert {v.package_name for v in result.analysis.vulnerabilities} == {
        "async",
        "body-parser",
        "express",
        "handlebars",
        "minimist",
        "qs",
    }


def test_pinning_every_fix_clears_all_cves() -> None:
    analysis = scenario(NPM)
    result = simulate_whatif(analysis, toggles(*remediation_options(analysis)))
    assert result.simulated.reachable_cves == 0
    assert result.analysis.vulnerabilities == ()
    # Topology is preserved: same node ids and edges.
    assert [n.id for n in result.analysis.nodes] == [n.id for n in analysis.nodes]
    assert result.analysis.edges == analysis.edges


def test_docker_remediations_lower_blast_radius_and_drift() -> None:
    analysis = scenario(DOCKER)
    result = simulate_whatif(analysis, toggles(*remediation_options(analysis)))
    assert result.baseline.unpinned_count == 3
    assert result.simulated.unpinned_count == 0
    assert result.simulated.copyleft_count == 0
    assert result.simulated.mutable_refs == 0
    assert result.delta.copyleft_count == -result.baseline.copyleft_count
    # The engine weights unpinned dependencies, so pinning lowers the score.
    assert result.simulated.blast_radius_score < result.baseline.blast_radius_score
    assert result.delta.blast_radius_score == (
        result.simulated.blast_radius_score - result.baseline.blast_radius_score
    )


def test_relicensing_only_affects_license_telemetry() -> None:
    analysis = scenario(DOCKER)
    option = next(o for o in remediation_options(analysis) if o.id.endswith(BASH))
    result = simulate_whatif(analysis, toggles(option))
    assert result.delta.copyleft_count == -1
    assert result.delta.license_risks == -1
    assert result.delta.unpinned_count == 0
    assert result.delta.blast_radius_score == 0
    bash = next(n for n in result.analysis.nodes if n.id == BASH)
    assert bash.license == PERMISSIVE_LICENSE


def test_metrics_project_the_kpi_bar() -> None:
    analysis = scenario(PYTHON)
    metrics = analysis_metrics(analysis)
    assert metrics.slopsquat_alerts == 2
    assert metrics.reachable_cves == metrics.total_cves == 2
    assert metrics.findings == len(analysis.findings)


def test_metrics_delta_is_signed() -> None:
    zero = WhatIfMetrics(**dict.fromkeys(WhatIfMetrics.model_fields, 0))
    ones = WhatIfMetrics(**dict.fromkeys(WhatIfMetrics.model_fields, 1))
    assert set(metrics_delta(zero, ones).model_dump().values()) == {1}
    assert set(metrics_delta(ones, zero).model_dump().values()) == {-1}


def test_simulation_is_deterministic() -> None:
    analysis = scenario(DOCKER)
    chosen = toggles(*remediation_options(analysis))
    first = simulate_whatif(analysis, chosen)
    second = simulate_whatif(analysis, list(reversed(chosen)))
    assert first.model_dump_json() == second.model_dump_json()


# --------------------------------------------------------------------------- #
# HTTP: POST /api/v1/whatif
# --------------------------------------------------------------------------- #


@pytest.fixture(scope="module")
def client() -> TestClient:
    return TestClient(app)


def test_whatif_scenario_lists_options_without_toggles(client: TestClient) -> None:
    response = client.post("/api/v1/whatif", json={"scenario_id": DOCKER})
    assert response.status_code == 200, response.text
    body = response.json()
    assert len(body["options"]) == 7
    assert body["applied"] == []
    assert body["remediated_node_ids"] == []
    assert body["baseline"] == body["simulated"]


def test_whatif_scenario_applies_toggles(client: TestClient) -> None:
    response = client.post(
        "/api/v1/whatif",
        json={
            "scenario_id": DOCKER,
            "remediations": [{"action": "pin_digest", "node_id": PYTHON_IMAGE}],
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["remediated_node_ids"] == [PYTHON_IMAGE]
    assert body["delta"]["unpinned_count"] == -1
    assert body["delta"]["mutable_refs"] == -1
    assert (
        body["simulated"]["blast_radius_score"]
        == (body["analysis"]["summary"]["blast_radius_score"])
    )


def test_whatif_inline_input_matches_engine(client: TestClient) -> None:
    dockerfile = "FROM python:latest\nFROM node:20.11.1 AS build\n"
    expected = analyze_content(dockerfile, None, "Dockerfile")
    options = remediation_options(expected)
    assert options
    response = client.post(
        "/api/v1/whatif",
        json={
            "base": {"content": dockerfile, "filename": "Dockerfile"},
            "remediations": [
                {"action": o.action, "node_id": o.node_id} for o in options
            ],
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    engine = simulate_whatif(expected, toggles(*options))
    assert body["simulated"] == engine.simulated.model_dump()
    assert body["simulated"]["unpinned_count"] == 0


def test_whatif_reports_unknown_toggles(client: TestClient) -> None:
    response = client.post(
        "/api/v1/whatif",
        json={
            "scenario_id": NPM,
            "remediations": [{"action": "pin_digest", "node_id": "npm:nope@1"}],
        },
    )
    assert response.status_code == 200
    assert response.json()["skipped"] == [
        "No 'pin_digest' remediation for 'npm:nope@1'."
    ]


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"scenario_id": NPM, "base": {"content": "FROM python:3.12\n"}},
    ],
)
def test_whatif_requires_exactly_one_source(
    client: TestClient, payload: dict[str, object]
) -> None:
    response = client.post("/api/v1/whatif", json=payload)
    assert response.status_code == 422


@pytest.mark.parametrize(
    "toggle",
    [
        {"action": "delete_everything", "node_id": "x"},
        {"action": "pin_digest", "node_id": ""},
        {"action": "pin_digest", "node_id": "x", "extra": True},
    ],
)
def test_whatif_rejects_invalid_toggles(
    client: TestClient, toggle: dict[str, object]
) -> None:
    response = client.post(
        "/api/v1/whatif", json={"scenario_id": NPM, "remediations": [toggle]}
    )
    assert response.status_code == 422


def test_whatif_unknown_scenario_is_404(client: TestClient) -> None:
    response = client.post("/api/v1/whatif", json={"scenario_id": "nope"})
    assert response.status_code == 404


def test_whatif_malformed_inline_input_is_400(client: TestClient) -> None:
    response = client.post(
        "/api/v1/whatif",
        json={"base": {"content": "{not json", "input_format": "package-lock.json"}},
    )
    assert response.status_code == 400


def test_whatif_body_size_guard(client: TestClient) -> None:
    response = client.post(
        "/api/v1/whatif",
        content=b"{}",
        headers={
            "content-type": "application/json",
            "content-length": str(MAX_BODY_BYTES + 1),
        },
    )
    assert response.status_code == 413
