"""UI contract tests for the editorial radial supply-chain cockpit."""

from __future__ import annotations

import re
import shutil
import subprocess  # nosec B404
from html.parser import HTMLParser
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from supply_radar.engine.models import InputFormat
from supply_radar.main import app

_STATIC_DIR = Path(__file__).resolve().parents[1] / "supply_radar" / "static"
_TEMPLATES_DIR = Path(__file__).resolve().parents[1] / "supply_radar" / "templates"

# Broader than the stop-gate pattern: pictographs, dingbats, symbols, VS16.
_EMOJI_RANGES = (
    (0x1F000, 0x1FAFF),
    (0x2600, 0x27BF),
    (0x2B00, 0x2BFF),
    (0x2300, 0x23FF),
    (0xFE0F, 0xFE0F),
    (0x200D, 0x200D),
)
_EMOJI = re.compile(
    "[" + "".join(f"{chr(lo)}-{chr(hi)}" for lo, hi in _EMOJI_RANGES) + "]"
)
# HTML-injection sinks that must never appear in cockpit assets.
_UNSAFE_SINKS = re.compile(
    r"\.(?:innerHTML|outerHTML)\b|insertAdjacentHTML|document\.write\b"
    r"|\beval\s*\(|new\s+Function\s*\("
)
_EXTERNAL_URL = re.compile(r"""(?:https?:)?//[a-z0-9.-]+\.[a-z]{2,}""", re.I)
# XML namespace identifiers are never fetched, so they are not external origins.
_XML_NAMESPACE = re.compile(r"http://www\.w3\.org/(?:2000/svg|1999/xlink)")
_REQUIRED_MODULES = (
    "api.js",
    "graph.js",
    "inspector.js",
    "exporter.js",
    "main.js",
    "diff.js",
    "whatif.js",
    "subgraph.js",
)
_JS_TESTS_DIR = Path(__file__).resolve().parent / "js"

_ASSETS = sorted(
    p.relative_to(_STATIC_DIR).as_posix()
    for p in _STATIC_DIR.rglob("*")
    if p.is_file() and p.suffix in {".js", ".css"}
)


class _TagCollector(HTMLParser):
    """Collect start tags with their attributes and inline script bodies."""

    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str]]] = []
        self.script_bodies: list[str] = []
        self._in_script = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, {k: v or "" for k, v in attrs}))
        self._in_script = tag == "script"

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_script = False

    def handle_data(self, data: str) -> None:
        if self._in_script and data.strip():
            self.script_bodies.append(data)

    def ids(self) -> set[str]:
        return {attrs["id"] for _, attrs in self.tags if "id" in attrs}

    def with_attr(self, name: str, value: str) -> list[dict[str, str]]:
        return [attrs for _, attrs in self.tags if attrs.get(name) == value]


@pytest.fixture(scope="module")
def client() -> TestClient:
    return TestClient(app)


@pytest.fixture(scope="module")
def index_html(client: TestClient) -> str:
    response = client.get("/")
    assert response.status_code == 200
    return response.text


@pytest.fixture(scope="module")
def page(index_html: str) -> _TagCollector:
    collector = _TagCollector()
    collector.feed(index_html)
    return collector


def test_index_declares_semantic_landmarks(page: _TagCollector) -> None:
    tag_names = {tag for tag, _ in page.tags}
    assert {"header", "main", "nav", "aside", "svg"} <= tag_names
    expected_ids = {
        "topbar",
        "kpi-bar",
        "graph-stage",
        "graph-svg",
        "graph-legend",
        "inspector",
        "risk-ledger",
        "status-line",
    }
    assert expected_ids <= page.ids()


def test_index_exposes_kpi_telemetry(page: _TagCollector) -> None:
    kpis = {attrs["data-kpi"] for _, attrs in page.tags if "data-kpi" in attrs}
    assert kpis == {"blast", "nodes", "cves", "slop", "drift"}


def test_index_exposes_scenario_and_analyze_controls(
    page: _TagCollector, index_html: str
) -> None:
    ids = page.ids()
    assert {"scenario-switcher", "analyze-toggle", "analyze-panel"} <= ids
    assert {"analyze-form", "analyze-content", "analyze-file", "analyze-format"} <= ids
    options = {attrs.get("value") for tag, attrs in page.tags if tag == "option"}
    assert {fmt.value for fmt in InputFormat} <= options
    assert "" in options  # auto-detect
    assert "OFFLINE L2" in index_html
    toggle = page.with_attr("id", "analyze-toggle")[0]
    assert toggle["aria-controls"] == "analyze-panel"
    assert toggle["aria-expanded"] == "false"


def test_index_exposes_graph_and_export_controls(page: _TagCollector) -> None:
    ids = page.ids()
    assert {"export-svg", "export-png", "reset-view"} <= ids
    layouts = {attrs["data-layout"] for _, attrs in page.tags if "data-layout" in attrs}
    assert layouts == {"radial", "layered"}
    legend_keys = {
        attrs["data-legend"] for _, attrs in page.tags if "data-legend" in attrs
    }
    assert legend_keys == {
        "critical",
        "high",
        "slop",
        "drift",
        "safe",
        "added",
        "remediated",
    }


def test_index_exposes_risk_first_scope_toggle(page: _TagCollector) -> None:
    toggle = page.with_attr("id", "scope-toggle")[0]
    assert toggle["role"] == "group"
    assert toggle["aria-label"] == "Graph scope"
    scopes = {
        attrs["data-scope"]: attrs for _, attrs in page.tags if "data-scope" in attrs
    }
    assert set(scopes) == {"risk", "full"}
    # Risk-First is the default view; Full Graph is an explicit opt-in.
    assert scopes["risk"]["aria-pressed"] == "true"
    assert scopes["full"]["aria-pressed"] == "false"
    assert all(attrs["type"] == "button" for attrs in scopes.values())


def test_index_exposes_hairball_guard_indicators(page: _TagCollector) -> None:
    assert {"scope-bar", "scope-pill", "scope-banner", "scope-lift"} <= page.ids()
    assert page.with_attr("id", "scope-bar")[0]["aria-live"] == "polite"
    assert "hidden" in page.with_attr("id", "scope-banner")[0]
    lift = page.with_attr("id", "scope-lift")[0]
    assert lift["type"] == "button"
    assert "hidden" in lift


def test_index_has_no_inline_event_handlers(page: _TagCollector) -> None:
    for tag, attrs in page.tags:
        inline = [name for name in attrs if name.startswith("on")]
        assert not inline, (tag, inline)


def test_main_wires_scope_toggle_by_delegation() -> None:
    source = (_STATIC_DIR / "js" / "main.js").read_text(encoding="utf-8")
    assert 'from "./subgraph.js"' in source
    assert 'byId("scope-toggle").addEventListener("click"' in source
    assert 'closest("[data-scope]")' in source
    assert "projectView(" in source
    assert "viewSummary(" in source
    # The scope note is drawn inside the SVG so exports carry the active subgraph.
    assert "summary.note" in source


def test_subgraph_module_is_pure_and_capped() -> None:
    source = (_STATIC_DIR / "js" / "subgraph.js").read_text(encoding="utf-8")
    for symbol in (
        "projectView",
        "riskFirstIds",
        "applyNodeCap",
        "prioritizeNodes",
        "viewSummary",
    ):
        assert f"export function {symbol}(" in source
    assert not re.search(r"\b(?:document|window|localStorage|fetch)\b", source)
    assert not re.search(r"^import\s", source, re.M)
    match = re.search(r"export const DEFAULT_NODE_CAP = (\d+);", source)
    assert match is not None
    assert 120 <= int(match.group(1)) <= 150
    assert "hairball guard active" in source


def test_inspector_labels_lockfile_signals() -> None:
    source = (_STATIC_DIR / "js" / "inspector.js").read_text(encoding="utf-8")
    for signal in (
        "missing_integrity_hash",
        "direct_url_dependency",
        "sdist_only_package",
        "npm_lifecycle_script",
        "expired_suppression",
        "unregistered_package",
    ):
        assert f"  {signal}: " in source, signal


def test_js_unit_suites_pass_under_node_test_runner() -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is not installed; skipping the node --test suites.")
    suites = sorted(str(p) for p in _JS_TESTS_DIR.glob("*.mjs"))
    assert any(s.endswith("subgraph.test.mjs") for s in suites)
    # Fixed local argv (resolved node binary + repo test files), no shell.
    completed = subprocess.run(  # noqa: S603  # nosec B603
        [node, "--test", *suites],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
        stdin=subprocess.DEVNULL,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert re.search(r"^# fail 0$", completed.stdout, re.M), completed.stdout
    passed = re.search(r"^# pass (\d+)$", completed.stdout, re.M)
    assert passed is not None
    assert int(passed.group(1)) >= 25, completed.stdout
    # The stdin harness registers itself as skipped instead of blocking on input.
    assert re.search(r"^# skipped 1$", completed.stdout, re.M), completed.stdout


def test_index_exposes_tabbed_risk_ledger(page: _TagCollector) -> None:
    tabs = [attrs for tag, attrs in page.tags if attrs.get("role") == "tab"]
    panels = {attrs["id"] for _, attrs in page.tags if attrs.get("role") == "tabpanel"}
    assert [tab["data-tab"] for tab in tabs] == ["vulns", "slop", "license", "input"]
    assert {tab["aria-controls"] for tab in tabs} == panels
    assert {"copy-pin", "inspector-path", "license-bar"} <= page.ids()


def test_index_loads_only_local_module_without_inline_scripts(
    page: _TagCollector,
) -> None:
    scripts = [attrs for tag, attrs in page.tags if tag == "script"]
    assert scripts == [{"type": "module", "src": "/static/js/main.js"}]
    assert page.script_bodies == []
    assert all(tag != "style" for tag, _ in page.tags)
    for tag, attrs in page.tags:
        for key in ("src", "href"):
            if key in attrs and tag in {"script", "link", "img"}:
                assert attrs[key].startswith("/static/"), (tag, attrs)


def test_contract_detectors_are_not_vacuous() -> None:
    assert _EMOJI.search(f"rocket {chr(0x1F680)}")
    assert _EMOJI.search(f"check {chr(0x2705)}")
    assert not _EMOJI.search("plain ASCII -> arrow | pipe")
    assert _UNSAFE_SINKS.search("el.innerHTML = payload")
    assert not _UNSAFE_SINKS.search("el.textContent = payload")
    assert _EXTERNAL_URL.search('src="https://cdn.example.com/x.js"')
    assert not _EXTERNAL_URL.search(
        _XML_NAMESPACE.sub("", "http://www.w3.org/2000/svg")
    )


def test_template_source_is_emoji_free() -> None:
    for template in _TEMPLATES_DIR.rglob("*.html"):
        source = template.read_text(encoding="utf-8")
        assert not _EMOJI.search(source), template
        assert not _UNSAFE_SINKS.search(source), template


def test_required_es_modules_exist() -> None:
    assert {f"js/{name}" for name in _REQUIRED_MODULES} <= set(_ASSETS)
    assert "css/cockpit.css" in _ASSETS


@pytest.mark.parametrize("asset", _ASSETS)
def test_static_asset_served_clean(client: TestClient, asset: str) -> None:
    response = client.get(f"/static/{asset}")
    assert response.status_code == 200
    body = response.text
    assert body.strip()
    assert not _EMOJI.search(body), asset
    assert not _UNSAFE_SINKS.search(body), asset
    assert not _EXTERNAL_URL.search(_XML_NAMESPACE.sub("", body)), asset


@pytest.mark.parametrize("asset", [a for a in _ASSETS if a.endswith(".js")])
def test_module_imports_resolve_locally(asset: str) -> None:
    source = (_STATIC_DIR / asset).read_text(encoding="utf-8")
    specifiers = re.findall(r"""^import\s[^;]*?from\s+["']([^"']+)["']""", source, re.M)
    for spec in specifiers:
        assert spec.startswith("./"), (asset, spec)
        assert (_STATIC_DIR / asset).parent.joinpath(spec).is_file(), (asset, spec)


def test_api_module_targets_versioned_endpoints() -> None:
    source = (_STATIC_DIR / "js" / "api.js").read_text(encoding="utf-8")
    for endpoint in (
        "/api/v1/meta",
        "/api/v1/scenarios",
        "/api/v1/analyze",
        "/api/v1/diff",
        "/api/v1/whatif",
    ):
        assert endpoint in source


def test_main_module_boots_default_scenario(client: TestClient) -> None:
    source = (_STATIC_DIR / "js" / "main.js").read_text(encoding="utf-8")
    assert "ai-slopsquatting-python" in source
    scenarios = client.get("/api/v1/scenarios").json()["scenarios"]
    assert "ai-slopsquatting-python" in {s["id"] for s in scenarios}
