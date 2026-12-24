"""Fail-closed ``defusedxml`` SVG validation for PR brief output."""

from __future__ import annotations

import pytest

from supply_radar.engine.scenarios import get_scenario
from supply_radar.engine.service import analyze_content
from supply_radar.exporters import brief as brief_module
from supply_radar.exporters.brief import render_pr_brief, render_summary_svg
from supply_radar.exporters.svg_safety import UnsafeSvgError, sanitize_svg
from supply_radar.schemas import AnalyzeResponse, GateReport

SVG_OPEN = '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10">'
XLINK_OPEN = (
    '<svg xmlns="http://www.w3.org/2000/svg" '
    'xmlns:xlink="http://www.w3.org/1999/xlink">'
)
PASSING = GateReport(verdict="pass", passed=True, checks=())


def _svg(inner: str, opening: str = SVG_OPEN) -> str:
    return f"{opening}{inner}</svg>"


@pytest.fixture(scope="module")
def analyses() -> list[AnalyzeResponse]:
    results = []
    for scenario_id in (
        "npm-transitive-pollution",
        "ai-slopsquatting-python",
        "unpinned-docker-copyleft",
    ):
        scenario = get_scenario(scenario_id)
        assert scenario is not None
        results.append(
            analyze_content(scenario.content, scenario.input_format, scenario.filename)
        )
    return results


# --------------------------------------------------------------------------- #
# Legitimate markup passes unchanged
# --------------------------------------------------------------------------- #


def test_legitimate_static_svg_is_returned_unchanged() -> None:
    markup = _svg(
        "<title>t</title><desc>d</desc>"
        '<g><rect x="0" y="0" width="1" height="1" fill="#fff"/>'
        '<line x1="0" y1="0" x2="1" y2="1" stroke="#000"/>'
        '<path d="M0 0L1 1"/><circle cx="1" cy="1" r="1"/>'
        '<ellipse cx="1" cy="1" rx="1" ry="1"/><polyline points="0,0 1,1"/>'
        '<polygon points="0,0 1,1 1,0"/>'
        "<text>a <tspan>b</tspan> javascript: is plain text here</text></g>"
    )
    assert sanitize_svg(markup) is markup


def test_local_fragment_links_and_plain_text_attributes_pass() -> None:
    markup = _svg(
        '<g aria-label="javascript:not-a-url.lock"><text xlink:href="#a">x</text></g>',
        XLINK_OPEN,
    )
    assert sanitize_svg(markup) == markup


def test_real_pr_brief_svgs_pass_validation(analyses: list[AnalyzeResponse]) -> None:
    hostile_uri = (
        '<script>alert(1)</script>" onload="x()" href="javascript:alert(1)'
        " &lt;!DOCTYPE x&gt; <![CDATA[ ]]>"
    )
    for analysis in analyses:
        for uri in ("uv.lock", hostile_uri, "javascript:alert(1)"):
            svg = render_summary_svg(analysis, PASSING, uri)
            assert sanitize_svg(svg) == svg
            assert svg in render_pr_brief(analysis, PASSING, uri)


def test_brief_rendering_fails_closed_when_svg_is_unsafe(
    analyses: list[AnalyzeResponse], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        brief_module, "_x", lambda value: str(value)
    )  # disable escaping to simulate a template regression
    with pytest.raises(UnsafeSvgError):
        render_pr_brief(analyses[0], PASSING, '" onload="alert(1)')


# --------------------------------------------------------------------------- #
# Hostile markup is rejected
# --------------------------------------------------------------------------- #

XXE = (
    '<?xml version="1.0"?><!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
    f"{SVG_OPEN}<text>&xxe;</text></svg>"
)
BILLION_LAUGHS = (
    '<!DOCTYPE svg [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;">]>'
    f"{SVG_OPEN}<text>&b;</text></svg>"
)
PLAIN_DOCTYPE = (
    '<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" '
    '"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">'
    f"{SVG_OPEN}</svg>"
)


@pytest.mark.parametrize(
    ("markup", "reason"),
    [
        pytest.param(XXE, "defusedxml", id="xxe-external-entity"),
        pytest.param(BILLION_LAUGHS, "defusedxml", id="entity-expansion"),
        pytest.param(PLAIN_DOCTYPE, "defusedxml", id="doctype"),
        pytest.param("<svg", "defusedxml", id="malformed"),
        pytest.param(_svg("<script>alert(1)</script>"), "script", id="script"),
        pytest.param(_svg('<script href="x.js"/>'), "not allowlisted", id="script-src"),
        pytest.param(
            _svg(
                "<foreignObject><body xmlns='http://www.w3.org/1999/xhtml'>"
                "<iframe/></body></foreignObject>"
            ),
            "foreignObject",
            id="foreign-object",
        ),
        pytest.param(_svg('<use href="#a"/>'), "use", id="use-element"),
        pytest.param(
            _svg('<set attributeName="href" to="javascript:alert(1)"/>'),
            "set",
            id="animation-set",
        ),
        pytest.param(_svg('<rect onload="alert(1)"/>'), "Event-handler", id="onload"),
        pytest.param(
            _svg('<rect ONCLICK="alert(1)"/>'), "Event-handler", id="onclick-upper"
        ),
        pytest.param(
            '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>',
            "Event-handler",
            id="root-onload",
        ),
        pytest.param(
            _svg('<a href="javascript:alert(1)"><text>x</text></a>'),
            "not allowlisted",
            id="anchor-element",
        ),
        pytest.param(
            _svg('<g href="javascript:alert(1)"/>'),
            "Forbidden URL scheme",
            id="javascript-href",
        ),
        pytest.param(
            _svg('<g xlink:href=" jav&#x09;ascript:alert(1)"/>', XLINK_OPEN),
            "Forbidden URL scheme",
            id="obfuscated-xlink-href",
        ),
        pytest.param(
            _svg('<g href="data:text/html;base64,PHNjcmlwdD4="/>'),
            "Forbidden URL scheme",
            id="data-html-href",
        ),
        pytest.param(
            _svg('<g href="VBScript:msgbox(1)"/>'),
            "Forbidden URL scheme",
            id="vbscript-href",
        ),
        pytest.param(
            _svg('<g href="https://evil.example/x.svg#a"/>'),
            "local fragment",
            id="external-href",
        ),
        pytest.param(
            _svg("<rect fill=\"url('javascript:alert(1)')\"/>"),
            "Forbidden URL scheme",
            id="javascript-in-url-function",
        ),
        pytest.param(
            '<html xmlns="http://www.w3.org/1999/xhtml"/>',
            "Root element",
            id="non-svg-root",
        ),
        pytest.param("<svg><rect/></svg>", "Root element", id="no-namespace"),
        pytest.param(
            _svg('<h:div xmlns:h="http://www.w3.org/1999/xhtml"/>'),
            "outside the SVG namespace",
            id="foreign-namespace-child",
        ),
    ],
)
def test_hostile_svg_is_rejected_fail_closed(markup: str, reason: str) -> None:
    with pytest.raises(UnsafeSvgError, match=reason):
        sanitize_svg(markup)


def test_unsafe_svg_error_is_a_value_error() -> None:
    assert issubclass(UnsafeSvgError, ValueError)
