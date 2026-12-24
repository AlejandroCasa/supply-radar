"""Differential PR gate (``--fail-on-new-only``): gate only newly introduced risk.

Given the suppression-filtered *effective* head analysis and the raw baseline,
:func:`new_only_view` keeps only risk absent from the baseline:

* CVEs whose ``(advisory, ecosystem, package)`` identity is new;
* findings whose ``(category, ecosystem, package)`` identity is new, plus every
  ``expired_suppression`` finding (an elapsed TTL always blocks);
* dependency nodes whose ``(ecosystem, package, license)`` is new, so the
  ``deny_licenses`` gate catches added packages and license drift only.

Identities are version-independent (see :mod:`supply_radar.engine.diff`), so a
legacy CVE that survives a version bump stays legacy instead of blocking.
"""

from __future__ import annotations

from dataclasses import dataclass

from supply_radar.engine.diff import finding_key, package_key, vulnerability_key
from supply_radar.schemas import (
    AnalyzeResponse,
    DependencyNode,
    SecurityFinding,
    VulnerabilityFinding,
)

ALWAYS_NEW_CATEGORIES = frozenset({"expired_suppression"})


@dataclass(frozen=True, slots=True)
class NewOnlyView:
    """Head analysis restricted to risk not present in the baseline."""

    analysis: AnalyzeResponse
    baseline_score: int
    excluded: int


def _license_identity(node: DependencyNode) -> tuple[str, str, str | None]:
    return (*package_key(node.ecosystem, node.name), node.license)


def new_vulnerabilities(
    head: AnalyzeResponse, base: AnalyzeResponse
) -> tuple[VulnerabilityFinding, ...]:
    """CVEs of ``head`` whose version-independent identity is absent in ``base``."""
    legacy = {vulnerability_key(item) for item in base.vulnerabilities}
    return tuple(v for v in head.vulnerabilities if vulnerability_key(v) not in legacy)


def _is_new_finding(finding: SecurityFinding, legacy: set[tuple[str, ...]]) -> bool:
    if finding.category in ALWAYS_NEW_CATEGORIES:
        return True
    return finding_key(finding) not in legacy


def new_findings(
    head: AnalyzeResponse, base: AnalyzeResponse
) -> tuple[SecurityFinding, ...]:
    """Findings of ``head`` absent in ``base`` (expired TTLs are always new)."""
    legacy: set[tuple[str, ...]] = {finding_key(f) for f in base.findings}
    return tuple(f for f in head.findings if _is_new_finding(f, legacy))


def _is_new_node(
    node: DependencyNode, legacy: set[tuple[str, str, str | None]]
) -> bool:
    return node.depth == 0 or _license_identity(node) not in legacy


def new_license_nodes(
    head: AnalyzeResponse, base: AnalyzeResponse
) -> tuple[DependencyNode, ...]:
    """Roots plus nodes whose ``(package, license)`` identity is new."""
    legacy = {_license_identity(node) for node in base.nodes}
    return tuple(n for n in head.nodes if _is_new_node(n, legacy))


def new_only_view(head: AnalyzeResponse, base: AnalyzeResponse) -> NewOnlyView:
    """Restrict ``head`` to CVEs, findings, and license nodes new versus ``base``."""
    vulns = new_vulnerabilities(head, base)
    findings = new_findings(head, base)
    nodes = new_license_nodes(head, base)
    excluded = len(head.vulnerabilities) - len(vulns)
    excluded += len(head.findings) - len(findings)
    view = head.model_copy(
        update={"vulnerabilities": vulns, "findings": findings, "nodes": nodes}
    )
    return NewOnlyView(
        analysis=view,
        baseline_score=base.summary.blast_radius_score,
        excluded=excluded,
    )
