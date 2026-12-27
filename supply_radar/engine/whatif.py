"""Deterministic "What-If" remediation simulator for the cockpit.

Every remediation rewrites a single node (version, license, or reference) and
the whole analysis is then re-summarized and re-audited with the exact same
offline detectors used by ``/api/v1/analyze``. Topology never changes, so the
simulated graph keeps every node id and edge of the baseline.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence

from supply_radar.engine.graph import summarize
from supply_radar.schemas import (
    AnalyzeResponse,
    DependencyNode,
    RemediationOption,
    RemediationToggle,
    SecurityFinding,
    VulnerabilityFinding,
    WhatIfAction,
    WhatIfMetrics,
    WhatIfResponse,
)
from supply_radar.secops.audit import audit_analysis
from supply_radar.secops.osv import safest_fix
from supply_radar.secops.slopsquatting import mutable_reasons

PERMISSIVE_LICENSE = "MIT"
DIGEST_LABEL = "immutable sha256 digest"
RELICENSABLE: frozenset[str] = frozenset(
    {"copyleft", "weak_copyleft", "source_available"}
)

Applier = Callable[[DependencyNode, RemediationOption], DependencyNode]


def option_id(action: WhatIfAction, node_id: str) -> str:
    """Return the stable identifier of a remediation option."""
    return f"{action}:{node_id}"


def simulated_digest(node_id: str) -> str:
    """Deterministic placeholder digest standing in for a resolved pin."""
    return "sha256:" + hashlib.sha256(node_id.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- #
# Option discovery
# --------------------------------------------------------------------------- #


def _group_by_node(
    vulnerabilities: Iterable[VulnerabilityFinding],
) -> dict[str, list[VulnerabilityFinding]]:
    grouped: dict[str, list[VulnerabilityFinding]] = {}
    for vuln in vulnerabilities:
        grouped.setdefault(vuln.node_id, []).append(vuln)
    return grouped


def fix_option(
    node_id: str, vulns: Sequence[VulnerabilityFinding]
) -> RemediationOption | None:
    """Pin a vulnerable node to the release clearing every fixable advisory."""
    fixable = [v for v in vulns if v.fixed_version]
    if not fixable:
        return None
    first = fixable[0]
    target = safest_fix(first.ecosystem, (str(v.fixed_version) for v in fixable))
    if target is None:
        return None
    return RemediationOption(
        id=option_id("pin_fixed_version", node_id),
        action="pin_fixed_version",
        node_id=node_id,
        package=first.package_name,
        ecosystem=first.ecosystem,
        title=f"Pin {first.package_name} to fixed release {target}",
        before=first.installed_version or "unversioned",
        after=target,
        clears=tuple(sorted({v.advisory_id for v in fixable})),
    )


def _license_option(
    finding: SecurityFinding, node: DependencyNode
) -> RemediationOption:
    return RemediationOption(
        id=option_id("relicense_permissive", node.id),
        action="relicense_permissive",
        node_id=node.id,
        package=node.name,
        ecosystem=node.ecosystem,
        title=f"Swap {node.name} for a {PERMISSIVE_LICENSE}-licensed equivalent",
        before=node.license or "none",
        after=PERMISSIVE_LICENSE,
        clears=(finding.id,),
    )


def _digest_option(finding: SecurityFinding, node: DependencyNode) -> RemediationOption:
    reference = node.tag or node.version or "unversioned"
    return RemediationOption(
        id=option_id("pin_digest", node.id),
        action="pin_digest",
        node_id=node.id,
        package=node.name,
        ecosystem=node.ecosystem,
        title=f"Pin {node.name} to an {DIGEST_LABEL}",
        before=reference,
        after=DIGEST_LABEL,
        clears=(finding.id,),
    )


def finding_option(
    finding: SecurityFinding, nodes: Mapping[str, DependencyNode]
) -> RemediationOption | None:
    """Map a license or mutable-reference finding onto its remediation."""
    node = nodes.get(finding.node_id or "")
    if node is None:
        return None
    if finding.category == "mutable_reference":
        return _digest_option(finding, node)
    if finding.category == "license_risk" and finding.license_category in RELICENSABLE:
        return _license_option(finding, node)
    return None


def remediation_options(analysis: AnalyzeResponse) -> tuple[RemediationOption, ...]:
    """Every remediation available for ``analysis``, sorted by option id."""
    nodes = {node.id: node for node in analysis.nodes}
    grouped = _group_by_node(analysis.vulnerabilities)
    candidates = [fix_option(node_id, vulns) for node_id, vulns in grouped.items()]
    candidates.extend(finding_option(f, nodes) for f in analysis.findings)
    unique = {option.id: option for option in candidates if option is not None}
    return tuple(unique[key] for key in sorted(unique))


# --------------------------------------------------------------------------- #
# Application
# --------------------------------------------------------------------------- #


def _pin_fixed(node: DependencyNode, option: RemediationOption) -> DependencyNode:
    return node.model_copy(update={"version": option.after, "pinned": True})


def _relicense(node: DependencyNode, option: RemediationOption) -> DependencyNode:
    return node.model_copy(update={"license": option.after})


def _pin_digest(node: DependencyNode, option: RemediationOption) -> DependencyNode:
    del option
    pinned = node.model_copy(update={"tag": None, "pinned": True})
    if mutable_reasons(pinned):
        # The version itself is a moving ref or range: replace it with a digest.
        pinned = pinned.model_copy(update={"version": simulated_digest(node.id)})
    return pinned


APPLIERS: dict[WhatIfAction, Applier] = {
    "pin_fixed_version": _pin_fixed,
    "relicense_permissive": _relicense,
    "pin_digest": _pin_digest,
}


def select_options(
    options: Sequence[RemediationOption], toggles: Iterable[RemediationToggle]
) -> tuple[tuple[RemediationOption, ...], tuple[str, ...]]:
    """Resolve toggles to known options; unknown toggles are reported."""
    by_id = {option.id: option for option in options}
    chosen: dict[str, RemediationOption] = {}
    skipped: list[str] = []
    for toggle in dict.fromkeys(toggles):
        key = option_id(toggle.action, toggle.node_id)
        if key in by_id:
            chosen[key] = by_id[key]
        else:
            skipped.append(f"No '{toggle.action}' remediation for '{toggle.node_id}'.")
    return tuple(chosen[key] for key in sorted(chosen)), tuple(skipped)


def apply_remediations(
    analysis: AnalyzeResponse, applied: Sequence[RemediationOption]
) -> AnalyzeResponse:
    """Rewrite remediated nodes, then re-summarize and re-audit the graph."""
    nodes = {node.id: node for node in analysis.nodes}
    for option in applied:
        nodes[option.node_id] = APPLIERS[option.action](nodes[option.node_id], option)
    rewritten = tuple(nodes[node.id] for node in analysis.nodes)
    rebuilt = analysis.model_copy(
        update={
            "nodes": rewritten,
            "summary": summarize(rewritten, len(analysis.edges)),
        }
    )
    return audit_analysis(rebuilt)


# --------------------------------------------------------------------------- #
# Telemetry
# --------------------------------------------------------------------------- #


def analysis_metrics(analysis: AnalyzeResponse) -> WhatIfMetrics:
    """Project ``analysis`` onto the cockpit KPI telemetry."""
    categories = Counter(finding.category for finding in analysis.findings)
    licenses = analysis.license_breakdown
    return WhatIfMetrics(
        blast_radius_score=analysis.summary.blast_radius_score,
        reachable_cves=sum(1 for v in analysis.vulnerabilities if v.reachability_paths),
        total_cves=len(analysis.vulnerabilities),
        unpinned_count=analysis.summary.unpinned_count,
        copyleft_count=licenses.copyleft + licenses.weak_copyleft,
        mutable_refs=categories["mutable_reference"],
        license_risks=categories["license_risk"],
        slopsquat_alerts=categories["typosquatting"] + categories["ai_slopsquatting"],
        findings=len(analysis.findings),
    )


def metrics_delta(baseline: WhatIfMetrics, simulated: WhatIfMetrics) -> WhatIfMetrics:
    """Return the signed ``simulated - baseline`` telemetry delta."""
    before = baseline.model_dump()
    after = simulated.model_dump()
    return WhatIfMetrics(**{key: after[key] - before[key] for key in before})


def simulate_whatif(
    analysis: AnalyzeResponse, toggles: Iterable[RemediationToggle]
) -> WhatIfResponse:
    """Apply ``toggles`` to ``analysis`` and report the before/after telemetry."""
    options = remediation_options(analysis)
    applied, skipped = select_options(options, toggles)
    simulated = apply_remediations(analysis, applied) if applied else analysis
    baseline_metrics = analysis_metrics(analysis)
    simulated_metrics = analysis_metrics(simulated)
    return WhatIfResponse(
        options=options,
        applied=applied,
        skipped=skipped,
        remediated_node_ids=tuple(sorted({option.node_id for option in applied})),
        baseline=baseline_metrics,
        simulated=simulated_metrics,
        delta=metrics_delta(baseline_metrics, simulated_metrics),
        analysis=simulated,
    )
