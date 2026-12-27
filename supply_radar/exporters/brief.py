"""GitHub-ready Markdown + inline SVG PR Supply-Chain Brief.

Every interpolated value is HTML-escaped (``html.escape(..., quote=True)``); in
Markdown cells ``|`` and ``@`` are additionally entity-encoded so untrusted
package names can neither break tables nor trigger GitHub ``@mentions``. The SVG
is assembled from string templates, contains no scripts or event handlers, has
no blank lines so Markdown keeps it as one HTML block, and is then validated
fail-closed by :func:`supply_radar.exporters.svg_safety.sanitize_svg`
(``defusedxml`` parse + element/attribute allowlist) before it is emitted.
"""

from __future__ import annotations

import html
from collections import Counter
from collections.abc import Iterable, Sequence

from supply_radar import __version__
from supply_radar.exporters.svg_safety import sanitize_svg
from supply_radar.schemas import (
    AnalyzeResponse,
    AppliedSuppression,
    ExpiredSuppression,
    GateCheck,
    GateReport,
    LicenseBreakdown,
    LicenseChange,
    PackageChange,
    SecurityFinding,
    Severity,
    SupplyDiffResponse,
    SuppressionReport,
    VulnerabilityFinding,
)

BRIEF_MARKER = "<!-- supply-radar:pr-brief -->"
MAX_TABLE_ROWS = 50
SEVERITIES: tuple[Severity, ...] = ("critical", "high", "medium", "low", "info")
_LICENSE_FIELDS: tuple[tuple[str, str], ...] = (
    ("permissive", "Permissive"),
    ("weak_copyleft", "Weak copyleft"),
    ("copyleft", "Strong copyleft"),
    ("source_available", "Source-available"),
    ("unknown", "Unknown / missing"),
)

_SVG_WIDTH = 720
_SVG_HEIGHT = 260
_FONT = "-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif"
_INK = "#1f2328"
_MUTED = "#59636e"
_HAIRLINE = "#d1d9e0"
_TRACK = "#eff2f5"
_GREEN = "#1a7f37"
_RED = "#cf222e"
_SEVERITY_COLORS: dict[Severity, str] = {
    "critical": "#a40e26",
    "high": "#cf222e",
    "medium": "#bf8700",
    "low": "#0969da",
    "info": "#818b98",
}


# --------------------------------------------------------------------------- #
# Escaping helpers
# --------------------------------------------------------------------------- #


def _x(value: object) -> str:
    """Escape any value for safe interpolation into SVG/HTML."""
    return html.escape(str(value), quote=True)


def _cell(value: object) -> str:
    """Escape a value for a Markdown table cell (HTML, pipes, mentions, lines)."""
    text = " ".join(str(value).split())
    return _x(text).replace("|", "&#124;").replace("@", "&#64;")


def _code(value: object) -> str:
    return f"<code>{_cell(value)}</code>"


def _table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> list[str]:
    lines = [
        "| " + " | ".join(headers) + " |",
        "|" + "|".join("---" for _ in headers) + "|",
    ]
    lines.extend("| " + " | ".join(row) + " |" for row in rows[:MAX_TABLE_ROWS])
    hidden = len(rows) - MAX_TABLE_ROWS
    if hidden > 0:
        lines.extend(("", f"_{hidden} more row(s) omitted; see the SARIF report._"))
    return lines


def _details(summary: str, body: Iterable[str]) -> list[str]:
    return ["<details>", f"<summary>{summary}</summary>", "", *body, "", "</details>"]


# --------------------------------------------------------------------------- #
# Inline SVG summary card
# --------------------------------------------------------------------------- #


def severity_counts(analysis: AnalyzeResponse) -> dict[Severity, int]:
    """Count vulnerabilities and findings together per severity."""
    counts: Counter[Severity] = Counter(v.severity for v in analysis.vulnerabilities)
    counts.update(f.severity for f in analysis.findings)
    return {severity: counts[severity] for severity in SEVERITIES}


def _score_color(score: int) -> str:
    if score >= 70:
        return _RED
    if score >= 40:
        return _SEVERITY_COLORS["medium"]
    return _GREEN


def _text(
    x: int,
    y: int,
    content: object,
    size: int = 12,
    *,
    fill: str = _INK,
    weight: str | None = None,
    anchor: str | None = None,
) -> str:
    attrs = f'x="{x}" y="{y}" font-size="{size}" fill="{_x(fill)}"'
    if weight is not None:
        attrs += f' font-weight="{_x(weight)}"'
    if anchor is not None:
        attrs += f' text-anchor="{_x(anchor)}"'
    return f"<text {attrs}>{_x(content)}</text>"


def _rect(x: int, y: int, width: int, height: int, fill: str) -> str:
    return (
        f'<rect x="{x}" y="{y}" width="{width}" height="{height}" rx="2" '
        f'fill="{_x(fill)}"/>'
    )


def _verdict_badge(gate_report: GateReport) -> list[str]:
    color = _GREEN if gate_report.passed else _RED
    return [
        _rect(_SVG_WIDTH - 112, 18, 88, 26, color),
        _text(
            _SVG_WIDTH - 68,
            36,
            gate_report.verdict.upper(),
            13,
            fill="#ffffff",
            weight="600",
            anchor="middle",
        ),
    ]


def _score_bar(score: int) -> list[str]:
    width = round(296 * max(0, min(score, 100)) / 100)
    return [
        _text(24, 78, "Blast radius score", 12, fill=_MUTED),
        _text(320, 78, f"{score} / 100", 12, weight="600", anchor="end"),
        _rect(24, 86, 296, 8, _TRACK),
        _rect(24, 86, width, 8, _score_color(score)),
    ]


def _stat(x: int, y: int, label: str, value: int) -> list[str]:
    return [
        _text(x, y, value, 20, weight="600"),
        _text(x, y + 18, label, 11, fill=_MUTED),
    ]


def _stats(analysis: AnalyzeResponse) -> list[str]:
    summary = analysis.summary
    items = (
        ("Total nodes", summary.total_nodes),
        ("Direct", summary.direct_count),
        ("Transitive", summary.transitive_count),
        ("Unpinned", summary.unpinned_count),
        ("CVEs", len(analysis.vulnerabilities)),
        ("Findings", len(analysis.findings)),
    )
    parts: list[str] = []
    for index, (label, value) in enumerate(items):
        row, column = divmod(index, 4)
        parts.extend(_stat(24 + column * 76, 136 + row * 56, label, value))
    return parts


def _severity_bars(counts: dict[Severity, int]) -> list[str]:
    peak = max(counts.values()) or 1
    parts = [
        _text(384, 78, "Vulnerabilities and findings by severity", 12, fill=_MUTED)
    ]
    for index, severity in enumerate(SEVERITIES):
        y = 96 + index * 26
        width = round(200 * counts[severity] / peak)
        parts.extend(
            [
                _text(384, y + 10, severity.capitalize(), 11, fill=_MUTED),
                _rect(450, y, 200, 12, _TRACK),
                _rect(450, y, width, 12, _SEVERITY_COLORS[severity]),
                _text(696, y + 10, counts[severity], 11, anchor="end"),
            ]
        )
    return parts


def render_summary_svg(
    analysis: AnalyzeResponse, gate_report: GateReport, artifact_uri: str
) -> str:
    """Render a static, script-free SVG summary card for the PR brief."""
    title = f"SupplyRadar supply-chain summary for {artifact_uri}"
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{_SVG_WIDTH}" '
        f'height="{_SVG_HEIGHT}" viewBox="0 0 {_SVG_WIDTH} {_SVG_HEIGHT}" '
        f'role="img" aria-label="{_x(title)}" font-family="{_x(_FONT)}">',
        f"<title>{_x(title)}</title>",
        f'<rect x="0.5" y="0.5" width="{_SVG_WIDTH - 1}" height="{_SVG_HEIGHT - 1}" '
        f'rx="6" fill="#ffffff" stroke="{_HAIRLINE}"/>',
        _text(24, 37, "SupplyRadar Supply-Chain Brief", 16, weight="600"),
        f'<line x1="24" y1="56" x2="{_SVG_WIDTH - 24}" y2="56" '
        f'stroke="{_HAIRLINE}" stroke-width="1"/>',
        *_verdict_badge(gate_report),
        *_score_bar(analysis.summary.blast_radius_score),
        *_stats(analysis),
        *_severity_bars(severity_counts(analysis)),
        _text(24, 240, f"{artifact_uri} | SupplyRadar {__version__}", 10, fill=_MUTED),
        "</svg>",
    ]
    return sanitize_svg("\n".join(parts))


# --------------------------------------------------------------------------- #
# Markdown sections
# --------------------------------------------------------------------------- #


def _summary_table(analysis: AnalyzeResponse, gate_report: GateReport) -> list[str]:
    summary = analysis.summary
    nodes = (
        f"{summary.total_nodes} / {summary.direct_count} / {summary.transitive_count}"
    )
    rows = [
        ["Verdict", f"**{gate_report.verdict.upper()}**"],
        ["Blast Radius Score", f"{summary.blast_radius_score} / 100"],
        ["Total / Direct / Transitive Nodes", nodes],
        ["CVEs", str(len(analysis.vulnerabilities))],
        ["Security Findings", str(len(analysis.findings))],
        ["Unpinned Count", str(summary.unpinned_count)],
    ]
    statuses = _import_status_counts(analysis)
    if statuses:
        rows.append(["CVE Import Status", statuses])
    return _table(("Metric", "Value"), rows)


def _import_status_counts(analysis: AnalyzeResponse) -> str:
    counts = Counter(
        item.import_status for item in analysis.vulnerabilities if item.import_status
    )
    return ", ".join(f"{count} {status}" for status, count in sorted(counts.items()))


def _gate_row(check: GateCheck) -> list[str]:
    status = "PASS" if check.passed else "**FAIL**"
    violations = "; ".join(check.violations[:5])
    if len(check.violations) > 5:
        violations += f"; +{len(check.violations) - 5} more"
    return [
        _code(check.name),
        status,
        _cell(check.threshold),
        _cell(check.observed),
        _cell(violations or "-"),
    ]


def _gate_mode_note(gate_report: GateReport) -> list[str]:
    if gate_report.mode != "new_only":
        return []
    return [
        "_Differential gate (`--fail-on-new-only`): only risk absent from the base "
        f"is gated; {gate_report.baseline_excluded} pre-existing CVE(s)/finding(s) "
        "excluded._",
        "",
    ]


def _gate_section(gate_report: GateReport) -> list[str]:
    lines = ["### CI Gates", "", *_gate_mode_note(gate_report)]
    if not gate_report.checks:
        return [*lines, "_No CI gates configured; reporting only._"]
    headers = ("Gate", "Status", "Threshold", "Observed", "Violations")
    return [*lines, *_table(headers, [_gate_row(c) for c in gate_report.checks])]


def _suppressed_row(item: AppliedSuppression) -> list[str]:
    return [
        _code(item.rule_id),
        _cell(item.target_kind),
        _code(item.target_id),
        _code(item.package),
        _cell(item.justification),
        _cell(item.expires),
    ]


def _expired_row(item: ExpiredSuppression) -> list[str]:
    return [
        _code(item.rule_id),
        _cell(item.source),
        _cell(item.justification),
        f"**{_cell(item.expires)}**",
    ]


def _suppression_section(report: SuppressionReport) -> list[str]:
    lines = [
        "### Risk Suppressions",
        "",
        f"{len(report.suppressed)} item(s) suppressed by {report.active_rules} "
        f"active rule(s); {len(report.expired)} expired (as of {_cell(report.as_of)}).",
    ]
    if report.expired:
        expired_headers = ("Expired rule", "Source", "Justification", "Expired")
        rows = [_expired_row(item) for item in report.expired]
        lines.extend(["", *_table(expired_headers, rows)])
    if report.suppressed:
        headers = ("Rule", "Kind", "Target", "Package", "Justification", "Expires")
        body = _table(headers, [_suppressed_row(i) for i in report.suppressed])
        lines.extend(["", *_details("Suppressed items (audit trail)", body)])
    return lines


def _path_text(item: VulnerabilityFinding) -> str:
    if not item.reachability_paths:
        return "-"
    return _code(" -> ".join(item.reachability_paths[0]))


def _vulnerability_row(item: VulnerabilityFinding) -> list[str]:
    depth = "-" if item.shortest_depth is None else str(item.shortest_depth)
    return [
        _code(item.advisory_id),
        _cell(", ".join(item.aliases) or "-"),
        _cell(item.severity),
        _cell("-" if item.cvss_score is None else f"{item.cvss_score:.1f}"),
        _code(f"{item.package_name}@{item.installed_version or 'unknown'}"),
        depth,
        _path_text(item),
        _code(item.recommended_pin) if item.recommended_pin else "-",
    ]


def _vulnerability_table(items: Sequence[VulnerabilityFinding]) -> list[str]:
    headers = (
        "Advisory",
        "Aliases",
        "Severity",
        "CVSS",
        "Package",
        "Depth",
        "Reachability path",
        "Recommended pin",
    )
    return _table(headers, [_vulnerability_row(item) for item in items])


def _vulnerability_section(analysis: AnalyzeResponse) -> list[str]:
    items = analysis.vulnerabilities
    summary = f"Vulnerability &amp; Reachability Paths ({len(items)})"
    if not items:
        return _details(summary, ["_No advisories matched the offline OSV catalog._"])
    return _details(summary, _vulnerability_table(items))


def _finding_detail(finding: SecurityFinding) -> str:
    parts: list[str] = []
    if finding.matched_package:
        parts.append(f"imitates {_code(finding.matched_package)}")
    if finding.distance is not None:
        parts.append(f"distance {finding.distance}")
    if finding.license_category:
        parts.append(_cell(finding.license_category))
    return ", ".join(parts) or "-"


def _finding_row(finding: SecurityFinding) -> list[str]:
    return [
        _cell(finding.severity),
        _cell(finding.category),
        _code(finding.package),
        _cell(finding.signal),
        _finding_detail(finding),
        _cell(finding.remediation),
    ]


def _finding_table(findings: Sequence[SecurityFinding]) -> list[str]:
    headers = ("Severity", "Category", "Package", "Signal", "Detail", "Remediation")
    return _table(headers, [_finding_row(f) for f in findings])


def _finding_section(analysis: AnalyzeResponse) -> list[str]:
    findings = analysis.findings
    summary = (
        "Slopsquatting, Typosquatting, Mutable References &amp; License Findings "
        f"({len(findings)})"
    )
    if not findings:
        return _details(summary, ["_No supply-chain risk findings._"])
    return _details(summary, _finding_table(findings))


def _share(count: int, total: int) -> str:
    return f"{100 * count / total:.1f}%" if total else "0.0%"


def _artifact_section(analysis: AnalyzeResponse) -> list[str]:
    """Artifacts merged by a directory scan, in deterministic path order."""
    rows = [
        [_code(item.path), _cell(item.input_format.value), str(item.package_count)]
        for item in analysis.artifacts
    ]
    return [
        f"### Scanned artifacts ({len(rows)})",
        "",
        *_table(("Artifact", "Format", "Nodes"), rows),
    ]


def _license_section(breakdown: LicenseBreakdown) -> list[str]:
    rows = [
        [
            label,
            str(getattr(breakdown, field)),
            _share(getattr(breakdown, field), breakdown.total),
        ]
        for field, label in _LICENSE_FIELDS
    ]
    rows.append(
        ["**Total**", str(breakdown.total), _share(breakdown.total, breakdown.total)]
    )
    catalog = _cell(breakdown.catalog_version or "n/a")
    body = [
        *_table(("Category", "Nodes", "Share"), rows),
        "",
        f"_SPDX catalog {catalog}._",
    ]
    return _details("SPDX License Breakdown", body)


# --------------------------------------------------------------------------- #
# PR diff section
# --------------------------------------------------------------------------- #


def _signed(value: int) -> str:
    return f"{value:+d}"


def _diff_overview(diff: SupplyDiffResponse) -> list[str]:
    delta = diff.blast_radius_delta
    rows = [
        ["Risk verdict", f"**{_cell(delta.verdict)}**"],
        [
            "Blast Radius Score",
            f"{delta.base_score} -> {delta.head_score} ({_signed(delta.score_delta)})",
        ],
        [
            "Added direct / transitive packages",
            f"{diff.added_direct_count} / {diff.added_transitive_count}",
        ],
        ["Removed packages", str(len(diff.removed_packages))],
        ["Version changes", str(len(diff.version_changes))],
        ["Newly introduced CVEs", str(len(diff.introduced_vulnerabilities))],
        ["Resolved CVEs", str(len(diff.resolved_vulnerabilities))],
        ["Newly introduced findings", str(len(diff.introduced_findings))],
        ["Unpinned delta", _signed(delta.unpinned_delta)],
    ]
    return _table(("Change", "Value"), rows)


def _added_row(change: PackageChange) -> list[str]:
    return [
        _code(change.name),
        _cell(change.ecosystem),
        _cell(", ".join(change.versions) or "-"),
        "direct" if change.direct else "transitive",
        _cell(change.license or "none"),
        _cell(change.license_category),
    ]


def _added_packages(diff: SupplyDiffResponse) -> list[str]:
    if not diff.added_packages:
        return []
    headers = ("Package", "Ecosystem", "Versions", "Scope", "License", "Category")
    rows = [_added_row(change) for change in diff.added_packages]
    return ["", "#### Added packages", "", *_table(headers, rows)]


def _introduced_vulnerabilities(diff: SupplyDiffResponse) -> list[str]:
    if not diff.introduced_vulnerabilities:
        return []
    table = _vulnerability_table(diff.introduced_vulnerabilities)
    return ["", "#### Newly introduced CVEs", "", *table]


def _introduced_findings(diff: SupplyDiffResponse) -> list[str]:
    if not diff.introduced_findings:
        return []
    table = _finding_table(diff.introduced_findings)
    return ["", "#### Newly introduced findings", "", *table]


def _drift_row(change: LicenseChange) -> list[str]:
    return [
        _code(change.name),
        _cell(change.change),
        _cell(f"{change.base_license or 'none'} ({change.base_category or 'n/a'})"),
        _cell(f"{change.head_license or 'none'} ({change.head_category})"),
    ]


def _license_drift(diff: SupplyDiffResponse) -> list[str]:
    changes = diff.license_drift.changes
    if not changes:
        return []
    headers = ("Package", "Change", "Base license", "Head license")
    rows = [_drift_row(change) for change in changes]
    return ["", "#### License drift", "", *_table(headers, rows)]


def _diff_section(diff: SupplyDiffResponse) -> list[str]:
    body = [
        *_diff_overview(diff),
        *_added_packages(diff),
        *_introduced_vulnerabilities(diff),
        *_introduced_findings(diff),
        *_license_drift(diff),
    ]
    verdict = _cell(diff.blast_radius_delta.verdict)
    return _details(f"PR Diff vs Base ({verdict})", body)


# --------------------------------------------------------------------------- #
# Public entry point
# --------------------------------------------------------------------------- #


def _header(gate_report: GateReport, artifact_uri: str) -> list[str]:
    outcome = (
        "all configured CI gates passed"
        if gate_report.passed
        else "one or more CI gates failed"
    )
    return [
        BRIEF_MARKER,
        "## SupplyRadar Supply-Chain Brief",
        "",
        f"**Verdict: {gate_report.verdict.upper()}** - {outcome} for "
        f"{_code(artifact_uri)}.",
    ]


def render_pr_brief(
    analysis: AnalyzeResponse,
    gate_report: GateReport,
    artifact_uri: str,
    diff: SupplyDiffResponse | None = None,
    suppressions: SuppressionReport | None = None,
) -> str:
    """Render the deterministic Markdown + SVG PR Supply-Chain Brief."""
    sections: list[list[str]] = [
        _header(gate_report, artifact_uri),
        _summary_table(analysis, gate_report),
        [render_summary_svg(analysis, gate_report, artifact_uri)],
        _gate_section(gate_report),
    ]
    if analysis.artifacts:
        sections.append(_artifact_section(analysis))
    if suppressions is not None:
        sections.append(_suppression_section(suppressions))
    sections += [
        _vulnerability_section(analysis),
        _finding_section(analysis),
        _license_section(analysis.license_breakdown),
    ]
    if diff is not None:
        sections.append(_diff_section(diff))
    sections.append([f"<sub>Generated offline by SupplyRadar {_x(__version__)}.</sub>"])
    return "\n\n".join("\n".join(section) for section in sections) + "\n"
