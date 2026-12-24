"""Combine every offline SecOps detector into a single graph audit.

Detectors use the bundled catalogs unless an :class:`AuditCatalogs` with
operator-supplied (still local, still offline) overrides is passed in.
"""

from __future__ import annotations

from collections.abc import Collection, Sequence
from dataclasses import dataclass
from pathlib import Path

from supply_radar.schemas import (
    AnalyzeResponse,
    DependencyNode,
    LicenseBreakdown,
    SecurityFinding,
)
from supply_radar.secops.catalog import TrustedCatalog, load_trusted_catalog
from supply_radar.secops.import_reachability import SourceImports, apply_import_status
from supply_radar.secops.licenses import audit_licenses
from supply_radar.secops.lockfile_signals import lockfile_signal_findings
from supply_radar.secops.osv import AdvisoryDatabase, match_vulnerabilities
from supply_radar.secops.osv_bundle import load_osv_bundle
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
    "lockfile_signal": 4,
    "registry_verification": 5,
    "expired_suppression": 6,
}


@dataclass(frozen=True, slots=True)
class AuditCatalogs:
    """Optional custom catalogs; ``None`` fields fall back to bundled defaults.

    A custom catalog fully overrides its bundled counterpart for this audit
    only; process-wide caches of the bundled catalogs are never mutated.
    """

    trusted: TrustedCatalog | None = None
    advisories: AdvisoryDatabase | None = None


DEFAULT_CATALOGS = AuditCatalogs()


def load_audit_catalogs(
    osv_bundle: Path | None = None, trusted_catalog: Path | None = None
) -> AuditCatalogs:
    """Load custom catalogs from local paths (raises ``CatalogError``)."""
    return AuditCatalogs(
        trusted=None
        if trusted_catalog is None
        else load_trusted_catalog(trusted_catalog),
        advisories=None if osv_bundle is None else load_osv_bundle(osv_bundle),
    )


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
    nodes: Sequence[DependencyNode],
    roots: Collection[str],
    trusted: TrustedCatalog | None = None,
) -> tuple[tuple[SecurityFinding, ...], LicenseBreakdown]:
    """Run name, mutable-reference, and license detectors on non-root nodes."""
    dependencies = [node for node in nodes if node.id not in roots and node.depth > 0]
    findings: list[SecurityFinding] = []
    for node in dependencies:
        for finding in (
            node_name_finding(node, trusted),
            mutable_reference_finding(node, trusted),
        ):
            if finding is not None:
                findings.append(finding)
        findings.extend(lockfile_signal_findings(node))
    license_findings, breakdown = audit_licenses(dependencies)
    findings.extend(license_findings)
    return sort_findings(findings), breakdown


def audit_analysis(
    response: AnalyzeResponse,
    catalogs: AuditCatalogs = DEFAULT_CATALOGS,
    source_imports: SourceImports | None = None,
) -> AnalyzeResponse:
    """Return ``response`` enriched with findings, licenses, and OSV matches.

    Findings on dev-scoped packages are always tagged ``DEV_ONLY``; passing
    ``source_imports`` (an offline source scan) additionally tags production
    packages ``IMPORTED_IN_PROD`` or ``LOCKFILE_ONLY``.
    """
    findings, breakdown = audit_nodes(
        response.nodes, frozenset(response.roots), catalogs.trusted
    )
    vulnerabilities = match_vulnerabilities(
        response.nodes, response.edges, response.roots, database=catalogs.advisories
    )
    audited = response.model_copy(
        update={
            "findings": findings,
            "license_breakdown": breakdown,
            "vulnerabilities": vulnerabilities,
        }
    )
    return apply_import_status(audited, source_imports)
