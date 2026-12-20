"""Combine every offline SecOps detector into a single graph audit."""

from __future__ import annotations

from collections.abc import Collection, Sequence

from supply_radar.schemas import (
    AnalyzeResponse,
    DependencyNode,
    LicenseBreakdown,
    SecurityFinding,
)
from supply_radar.secops.licenses import audit_licenses
from supply_radar.secops.osv import match_vulnerabilities
from supply_radar.secops.slopsquatting import (
    mutable_reference_finding,
    node_name_finding,
)

_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_CATEGORY_RANK = {
    "typosquatting": 0,
    "ai_slopsquatting": 1,
    "mutable_reference": 2,
    "license_risk": 3,
}


def sort_findings(findings: Sequence[SecurityFinding]) -> tuple[SecurityFinding, ...]:
    """Order findings by severity, then category, then subject (deterministic)."""
    return tuple(
        sorted(
            findings,
            key=lambda f: (
                _SEVERITY_RANK[f.severity],
                _CATEGORY_RANK[f.category],
                f.id,
            ),
        )
    )


def audit_nodes(
    nodes: Sequence[DependencyNode], roots: Collection[str]
) -> tuple[tuple[SecurityFinding, ...], LicenseBreakdown]:
    """Run name, mutable-reference, and license detectors on non-root nodes."""
    dependencies = [node for node in nodes if node.id not in roots and node.depth > 0]
    findings: list[SecurityFinding] = []
    for node in dependencies:
        for finding in (node_name_finding(node), mutable_reference_finding(node)):
            if finding is not None:
                findings.append(finding)
    license_findings, breakdown = audit_licenses(dependencies)
    findings.extend(license_findings)
    return sort_findings(findings), breakdown


def audit_analysis(response: AnalyzeResponse) -> AnalyzeResponse:
    """Return ``response`` enriched with findings, licenses, and OSV matches."""
    findings, breakdown = audit_nodes(response.nodes, frozenset(response.roots))
    vulnerabilities = match_vulnerabilities(
        response.nodes, response.edges, response.roots
    )
    return response.model_copy(
        update={
            "findings": findings,
            "license_breakdown": breakdown,
            "vulnerabilities": vulnerabilities,
        }
    )
