"""Deterministic structural ``base`` vs ``head`` supply-chain diff for PRs."""

from __future__ import annotations

from collections.abc import Callable, Hashable, Iterable, Sequence
from dataclasses import dataclass

from supply_radar.schemas import (
    AnalyzeResponse,
    BlastRadiusDelta,
    DependencyNode,
    LicenseBreakdown,
    LicenseCategory,
    LicenseCategoryDelta,
    LicenseChange,
    LicenseDrift,
    PackageChange,
    RiskVerdict,
    SecurityFinding,
    SupplyDiffResponse,
    VersionChange,
    VulnerabilityFinding,
)
from supply_radar.secops.audit import sort_findings
from supply_radar.secops.licenses import classify_license, strictest

PackageKey = tuple[str, str]
NON_PERMISSIVE: frozenset[LicenseCategory] = frozenset(
    {"copyleft", "weak_copyleft", "source_available", "unknown"}
)
_CATEGORY_FIELDS = (
    "total",
    "permissive",
    "weak_copyleft",
    "copyleft",
    "source_available",
    "unknown",
)


@dataclass(frozen=True, slots=True)
class PackageView:
    """All resolved nodes sharing one ``(ecosystem, name)`` identity."""

    name: str
    ecosystem: str
    versions: tuple[str, ...]
    direct: bool
    licenses: tuple[str, ...]

    @property
    def license(self) -> str | None:
        """Distinct SPDX expressions joined deterministically, or ``None``."""
        return " | ".join(self.licenses) if self.licenses else None

    @property
    def license_category(self) -> LicenseCategory:
        """Strictest category across every resolved node of this package."""
        if not self.licenses:
            return "unknown"
        return strictest(classify_license(item) for item in self.licenses)


def package_key(ecosystem: str, name: str) -> PackageKey:
    """Return the version-independent identity of a package."""
    return (ecosystem.lower(), name.lower())


def _dependencies(response: AnalyzeResponse) -> list[DependencyNode]:
    roots = frozenset(response.roots)
    return [n for n in response.nodes if n.id not in roots and n.depth > 0]


def package_views(response: AnalyzeResponse) -> dict[PackageKey, PackageView]:
    """Group the non-root nodes of ``response`` by package identity."""
    grouped: dict[PackageKey, list[DependencyNode]] = {}
    for node in _dependencies(response):
        grouped.setdefault(package_key(node.ecosystem, node.name), []).append(node)
    return {key: _view(nodes) for key, nodes in grouped.items()}


def _view(nodes: Sequence[DependencyNode]) -> PackageView:
    first = nodes[0]
    return PackageView(
        name=first.name,
        ecosystem=first.ecosystem,
        versions=tuple(sorted({n.version for n in nodes if n.version is not None})),
        direct=any(n.direct for n in nodes),
        licenses=tuple(sorted({n.license for n in nodes if n.license})),
    )


def _package_change(view: PackageView) -> PackageChange:
    return PackageChange(
        name=view.name,
        ecosystem=view.ecosystem,
        versions=view.versions,
        direct=view.direct,
        license=view.license,
        license_category=view.license_category,
    )


def _version_change(base: PackageView, head: PackageView) -> VersionChange:
    return VersionChange(
        name=head.name,
        ecosystem=head.ecosystem,
        base_versions=base.versions,
        head_versions=head.versions,
        direct=head.direct,
    )


def _only_in(
    left: dict[PackageKey, PackageView], right: dict[PackageKey, PackageView]
) -> tuple[PackageChange, ...]:
    return tuple(_package_change(left[key]) for key in sorted(left.keys() - right))


def _version_changes(
    base: dict[PackageKey, PackageView], head: dict[PackageKey, PackageView]
) -> tuple[VersionChange, ...]:
    shared = sorted(base.keys() & head.keys())
    return tuple(
        _version_change(base[key], head[key])
        for key in shared
        if base[key].versions != head[key].versions
    )


def _keyed_delta[T](
    base: Iterable[T], head: Iterable[T], key: Callable[[T], Hashable]
) -> tuple[list[T], list[T]]:
    """Return ``(introduced, resolved)`` items by stable ``key``."""
    base_items = list(base)
    head_items = list(head)
    base_keys = {key(item) for item in base_items}
    head_keys = {key(item) for item in head_items}
    introduced = [item for item in head_items if key(item) not in base_keys]
    resolved = [item for item in base_items if key(item) not in head_keys]
    return introduced, resolved


def vulnerability_key(item: VulnerabilityFinding) -> tuple[str, str, str]:
    """Stable advisory identity that survives a still-vulnerable version bump."""
    return (item.advisory_id, *package_key(item.ecosystem, item.package_name))


def finding_key(item: SecurityFinding) -> tuple[str, str, str]:
    """Stable finding identity independent of resolved versions."""
    return (item.category, *package_key(item.ecosystem, item.package))


def _license_change(base: PackageView, head: PackageView) -> LicenseChange | None:
    base_category = base.license_category
    head_category = head.license_category
    if base.licenses == head.licenses and base_category == head_category:
        return None
    return LicenseChange(
        name=head.name,
        ecosystem=head.ecosystem,
        base_license=base.license,
        head_license=head.license,
        base_category=base_category,
        head_category=head_category,
        change="changed",
    )


def _added_license_change(head: PackageView) -> LicenseChange | None:
    if head.license_category not in NON_PERMISSIVE:
        return None
    return LicenseChange(
        name=head.name,
        ecosystem=head.ecosystem,
        base_license=None,
        head_license=head.license,
        base_category=None,
        head_category=head.license_category,
        change="added_non_permissive",
    )


def category_deltas(
    base: LicenseBreakdown, head: LicenseBreakdown
) -> LicenseCategoryDelta:
    """Return per-category ``head - base`` license counts."""
    deltas = {f: getattr(head, f) - getattr(base, f) for f in _CATEGORY_FIELDS}
    return LicenseCategoryDelta(**deltas)


def license_drift(
    base: AnalyzeResponse,
    head: AnalyzeResponse,
    views: tuple[dict[PackageKey, PackageView], dict[PackageKey, PackageView]],
) -> LicenseDrift:
    """Detect SPDX/category drift and newly added non-permissive packages."""
    base_views, head_views = views
    candidates: list[LicenseChange | None] = []
    for key in sorted(head_views):
        if key in base_views:
            candidates.append(_license_change(base_views[key], head_views[key]))
        else:
            candidates.append(_added_license_change(head_views[key]))
    return LicenseDrift(
        changes=tuple(change for change in candidates if change is not None),
        category_deltas=category_deltas(base.license_breakdown, head.license_breakdown),
    )


def risk_verdict(score_delta: int, introduced: int, resolved: int) -> RiskVerdict:
    """Classify the overall change; new risk always outranks resolved risk."""
    if introduced > 0 or score_delta > 0:
        return "increased_risk"
    if resolved > 0 or score_delta < 0:
        return "reduced_risk"
    return "unchanged"


def blast_radius_delta(
    base: AnalyzeResponse, head: AnalyzeResponse, introduced: int, resolved: int
) -> BlastRadiusDelta:
    """Compute graph-level metric deltas and the deterministic verdict."""
    score_delta = head.summary.blast_radius_score - base.summary.blast_radius_score
    return BlastRadiusDelta(
        base_score=base.summary.blast_radius_score,
        head_score=head.summary.blast_radius_score,
        score_delta=score_delta,
        total_nodes_delta=head.summary.total_nodes - base.summary.total_nodes,
        unpinned_delta=head.summary.unpinned_count - base.summary.unpinned_count,
        verdict=risk_verdict(score_delta, introduced, resolved),
    )


def diff_analyses(base: AnalyzeResponse, head: AnalyzeResponse) -> SupplyDiffResponse:
    """Structurally diff two analyses of the same project (``base`` -> ``head``)."""
    base_views = package_views(base)
    head_views = package_views(head)
    added = _only_in(head_views, base_views)
    new_vulns, fixed_vulns = _keyed_delta(
        base.vulnerabilities, head.vulnerabilities, vulnerability_key
    )
    new_findings, fixed_findings = _keyed_delta(
        base.findings, head.findings, finding_key
    )
    introduced = len(new_vulns) + len(new_findings)
    resolved = len(fixed_vulns) + len(fixed_findings)
    return SupplyDiffResponse(
        added_packages=added,
        removed_packages=_only_in(base_views, head_views),
        version_changes=_version_changes(base_views, head_views),
        added_direct_count=sum(1 for item in added if item.direct),
        added_transitive_count=sum(1 for item in added if not item.direct),
        introduced_vulnerabilities=tuple(new_vulns),
        resolved_vulnerabilities=tuple(fixed_vulns),
        introduced_findings=sort_findings(new_findings),
        resolved_findings=sort_findings(fixed_findings),
        license_drift=license_drift(base, head, (base_views, head_views)),
        blast_radius_delta=blast_radius_delta(base, head, introduced, resolved),
    )
