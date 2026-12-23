"""UI contract tests for the editorial radial supply-chain cockpit."""

from __future__ import annotations

import re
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
)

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
