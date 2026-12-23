"""UI contract tests for the PR diff view and live What-If remediation toggles."""

from __future__ import annotations

import json
import shutil
import subprocess  # nosec B404 - runs the local Node harness with fixed argv
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from supply_radar.engine.models import InputFormat
from supply_radar.engine.whatif import analysis_metrics
from supply_radar.main import app
from supply_radar.schemas import AnalyzeResponse

_ROOT = Path(__file__).resolve().parents[1]
_JS = _ROOT / "supply_radar" / "static" / "js"
_HARNESS = Path(__file__).resolve().parent / "js" / "cockpit_math.mjs"
DOCKER = "unpinned-docker-copyleft"


class _Ids(HTMLParser):
    """Collect element attributes keyed by id."""

    def __init__(self) -> None:
        super().__init__()
        self.by_id: dict[str, dict[str, str]] = {}
        self.tags: list[tuple[str, dict[str, str]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {k: v or "" for k, v in attrs}
        self.tags.append((tag, values))
        if "id" in values:
            self.by_id[values["id"]] = values


@pytest.fixture(scope="module")
def client() -> TestClient:
    return TestClient(app)


@pytest.fixture(scope="module")
def page(client: TestClient) -> _Ids:
    parser = _Ids()
    parser.feed(client.get("/").text)
    return parser


def _source(name: str) -> str:
    return (_JS / name).read_text(encoding="utf-8")


# --------------------------------------------------------------------------- #
# HTML structure
# --------------------------------------------------------------------------- #


def test_pr_diff_toggle_sits_next_to_analyze_input(page: _Ids) -> None:
    toggle = page.by_id["diff-toggle"]
    assert toggle["aria-controls"] == "diff-panel"
    assert toggle["aria-expanded"] == "false"
    assert "hidden" in page.by_id["diff-panel"]
    ids = [attrs.get("id") for _, attrs in page.tags]
    assert ids.index("analyze-toggle") < ids.index("diff-toggle")


def test_pr_diff_panel_has_base_head_form_and_result_lists(page: _Ids) -> None:
    form_ids = {
        "diff-form",
        "diff-base",
        "diff-head",
        "diff-format",
        "diff-submit",
        "diff-error",
        "diff-use-current",
        "diff-copy-base",
        "diff-clear",
    }
    result_ids = {
        "diff-results",
        "diff-verdict",
        "diff-stats",
        "diff-added",
        "diff-removed",
        "diff-versions",
        "diff-cves",
        "diff-alerts",
        "diff-licenses",
    }
    assert form_ids | result_ids <= page.by_id.keys()
    counts = {a["data-diff-count"] for _, a in page.tags if "data-diff-count" in a}
    assert counts == {"added", "removed", "versions", "cves", "alerts", "licenses"}
    formats = {
        attrs["value"]
        for tag, attrs in page.tags
        if tag == "option" and "value" in attrs
    }
    assert {fmt.value for fmt in InputFormat} <= formats


def test_whatif_panel_lives_in_the_inspector(page: _Ids, client: TestClient) -> None:
    html = client.get("/").text
    inspector = html[html.index('id="inspector"') : html.index("</aside>")]
    for element_id in (
        "whatif-panel",
        "whatif-list",
        "whatif-summary",
        "whatif-reset",
        "whatif-count",
        "whatif-caption",
    ):
        assert f'id="{element_id}"' in inspector
    assert "disabled" in page.by_id["whatif-reset"]


def test_every_kpi_card_has_a_delta_badge(page: _Ids) -> None:
    kpis = [attrs["data-kpi"] for _, attrs in page.tags if "data-kpi" in attrs]
    badges = [attrs for _, attrs in page.tags if "data-kpi-delta" in attrs]
    assert len(badges) == len(kpis) == 5
    assert all("hidden" in badge for badge in badges)


def test_legend_explains_diff_and_remediation_marks(page: _Ids) -> None:
    legend = {a["data-legend"] for _, a in page.tags if "data-legend" in a}
    assert {"added", "remediated"} <= legend


def test_new_icons_are_inline_svg(client: TestClient) -> None:
    html = client.get("/").text
    for anchor in ('id="diff-toggle"', 'id="diff-clear"', 'id="whatif-title"'):
        block = html[html.index(anchor) : html.index(anchor) + 900]
        assert "<svg" in block
        assert 'aria-hidden="true"' in block


# --------------------------------------------------------------------------- #
# ES module contracts
# --------------------------------------------------------------------------- #


def test_api_module_targets_diff_and_whatif_endpoints() -> None:
    source = _source("api.js")
    assert '"/api/v1/diff"' in source
    assert '"/api/v1/whatif"' in source
    assert "export function diffInputs" in source
    assert "export function simulateWhatIf" in source


def test_main_module_wires_diff_and_whatif() -> None:
    source = _source("main.js")
    assert 'from "./diff.js"' in source
    assert 'from "./whatif.js"' in source
    assert "simulateWhatIf" in source
    assert "diffInputs" in source
    # Stale What-If responses are discarded by sequence number.
    assert "seq !== state.whatifSeq" in source


def test_graph_supports_diff_and_remediation_marks() -> None:
    source = _source("graph.js")
    assert '"data-mark"' in source
    for mark in ("added", "changed", "remediated"):
        assert f"{mark}:" in source
    css = (_ROOT / "supply_radar" / "static" / "css" / "cockpit.css").read_text(
        encoding="utf-8"
    )
    for mark in ("added", "changed", "remediated"):
        assert f'.node[data-mark="{mark}"] .node-mark' in css


def test_whatif_toggles_are_accessible_switches() -> None:
    source = _source("whatif.js")
    assert 'role: "switch"' in source
    assert 'type: "checkbox"' in source
    assert "aria-label" in source


# --------------------------------------------------------------------------- #
# Real-time delta math (Node cross-check against the server engine)
# --------------------------------------------------------------------------- #


def npm_lock(*, lodash: str, minimist: bool) -> str:
    deps: dict[str, str] = {"lodash": "^4.17.14"}
    packages: dict[str, Any] = {
        "": {"name": "web", "version": "1.0.0", "dependencies": {"async": "^2.6.3"}},
        "node_modules/async": {
            "version": "2.6.4",
            "license": "MIT",
            "dependencies": deps,
        },
        "node_modules/lodash": {"version": lodash, "license": "MIT"},
    }
    if minimist:
        deps["minimist"] = "^1.2.5"
        packages["node_modules/minimist"] = {"version": "1.2.5", "license": "GPL-3.0"}
    return json.dumps(
        {"name": "web", "version": "1.0.0", "lockfileVersion": 3, "packages": packages}
    )


@pytest.fixture(scope="module")
def payloads(client: TestClient) -> dict[str, Any]:
    base = {"content": npm_lock(lodash="4.17.21", minimist=False)}
    head = {"content": npm_lock(lodash="4.17.15", minimist=True)}
    diff = client.post("/api/v1/diff", json={"base": base, "head": head})
    assert diff.status_code == 200, diff.text
    options = client.post("/api/v1/whatif", json={"scenario_id": DOCKER}).json()
    chosen = [
        {"action": o["action"], "node_id": o["node_id"]} for o in options["options"]
    ]
    whatif = client.post(
        "/api/v1/whatif", json={"scenario_id": DOCKER, "remediations": chosen}
    ).json()
    whatif["baseline_analysis"] = client.get(f"/api/v1/scenarios/{DOCKER}").json()[
        "analysis"
    ]
    return {
        "base": client.post("/api/v1/analyze", json=base).json(),
        "head": client.post("/api/v1/analyze", json=head).json(),
        "diff": diff.json(),
        "whatif": whatif,
    }


@pytest.fixture(scope="module")
def rendered(payloads: dict[str, Any]) -> dict[str, Any]:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is not installed; skipping the ES module math harness.")
    # Fixed local argv (resolved node binary + repo harness), no shell.
    completed = subprocess.run(  # noqa: S603  # nosec B603
        [node, str(_HARNESS)],
        input=json.dumps(payloads),
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    result: dict[str, Any] = json.loads(completed.stdout)
    return result


def test_js_kpi_metrics_match_server_metrics(
    payloads: dict[str, Any], rendered: dict[str, Any]
) -> None:
    for side in ("base", "head"):
        server = analysis_metrics(AnalyzeResponse.model_validate(payloads[side]))
        kpi = rendered[f"kpi{side.capitalize()}"]
        assert kpi["blast"] == server.blast_radius_score
        assert kpi["cves"] == server.reachable_cves
        assert kpi["slop"] == server.slopsquat_alerts
        assert kpi["drift"] == server.copyleft_count + server.unpinned_count


def test_js_pr_diff_deltas_match_diff_endpoint(
    payloads: dict[str, Any], rendered: dict[str, Any]
) -> None:
    delta = payloads["diff"]["blast_radius_delta"]
    kpi = rendered["kpiDiffDelta"]
    assert kpi["blast"] == delta["score_delta"]
    assert kpi["nodes"] == delta["total_nodes_delta"]
    introduced = len(payloads["diff"]["introduced_vulnerabilities"])
    resolved = len(payloads["diff"]["resolved_vulnerabilities"])
    assert kpi["cves"] == introduced - resolved > 0
    assert kpi["drift"] == 1  # minimist arrives under GPL-3.0
    sign = "+" if delta["score_delta"] > 0 else ""
    assert rendered["scoreLine"] == (
        f"{delta['base_score']} -> {delta['head_score']} ({sign}{delta['score_delta']})"
    )


def test_js_marks_highlight_added_and_changed_nodes(rendered: dict[str, Any]) -> None:
    assert rendered["marks"] == {
        "npm:minimist@1.2.5": "added",
        "npm:lodash@4.17.15": "changed",
    }


def test_js_whatif_deltas_match_whatif_endpoint(
    payloads: dict[str, Any], rendered: dict[str, Any]
) -> None:
    server = payloads["whatif"]["delta"]
    assert rendered["whatifDelta"] == server
    kpi = rendered["kpiWhatIfDelta"]
    assert kpi["blast"] == server["blast_radius_score"] < 0
    assert kpi["cves"] == server["reachable_cves"]
    assert kpi["drift"] == server["copyleft_count"] + server["unpinned_count"]
    assert kpi["nodes"] == 0


def test_js_delta_formatting_and_tones(rendered: dict[str, Any]) -> None:
    assert rendered["formatted"] == ["+5", "-12", "0"]
    assert rendered["tones"] == ["worse", "better", "flat", "flat"]
    assert rendered["packageKey"] == "pypi\nrequests"


def test_js_selected_remediations_are_sorted_toggles(
    payloads: dict[str, Any], rendered: dict[str, Any]
) -> None:
    options = payloads["whatif"]["options"]
    expected = [
        {"action": o["action"], "node_id": o["node_id"]}
        for i, o in enumerate(options)
        if i % 2 == 0
    ]
    assert rendered["remediations"] == expected
