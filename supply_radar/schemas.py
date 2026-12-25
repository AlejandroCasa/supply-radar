"""Pydantic v2 API contracts for SupplyRadar."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from supply_radar.engine.models import DependencyScope, InputFormat

ImportStatus = Literal["IMPORTED_IN_PROD", "LOCKFILE_ONLY", "DEV_ONLY"]
_IMPORT_STATUS_DESCRIPTION = (
    "Import-level reachability: DEV_ONLY for dev-scoped packages; with a source "
    "scan, IMPORTED_IN_PROD when production code imports it (or a package that "
    "depends on it), else LOCKFILE_ONLY. Null when undetermined."
)


class HealthResponse(BaseModel):
    """Health probe payload."""

    model_config = ConfigDict(frozen=True)

    status: str
    service: str
    version: str
    environment: str


class ServiceMetaResponse(BaseModel):
    """Service capability metadata payload."""

    model_config = ConfigDict(frozen=True)

    service: str
    version: str
    mode: str
    supported_inputs: tuple[str, ...]


class DependencyNode(BaseModel):
    """A package, image, or build stage in the analyzed dependency graph."""

    model_config = ConfigDict(frozen=True)

    id: str
    name: str
    version: str | None
    ecosystem: str
    depth: int = Field(ge=0, description="0 for roots, 1 for direct, >=2 transitive.")
    direct: bool
    fan_in: int = Field(ge=0, description="Number of packages depending on this.")
    fan_out: int = Field(ge=0, description="Number of dependencies of this package.")
    transitive_reach: int = Field(
        ge=0,
        description="Distinct upstream dependents exposed if this node is compromised.",
    )
    license: str | None = None
    pinned: bool
    tag: str | None = None
    purl: str | None = None
    source: str | None = None
    scope: str | None = Field(
        default=None,
        description="Dependency scope marker such as 'dev', 'optional', or 'indirect'.",
    )
    dependency_scope: DependencyScope = Field(
        default="prod",
        description="Classified scope: 'prod', 'dev', or 'unknown' when the input "
        "format does not declare dev vs production membership.",
    )
    has_integrity: bool | None = Field(
        default=None,
        description="Whether the lockfile records a content integrity hash; null "
        "when the format or source kind carries no integrity digest.",
    )
    direct_url: str | None = Field(
        default=None,
        description="Direct VCS/tarball/URL source bypassing the package registry.",
    )
    sdist_only: bool = Field(
        default=False,
        description="Python package locked to a source distribution without wheels.",
    )
    install_scripts: tuple[str, ...] = Field(
        default=(),
        description="npm lifecycle install hooks (or build markers) it executes.",
    )
    artifacts: tuple[str, ...] = Field(
        default=(),
        description="Repository-relative artifacts declaring this node (directory "
        "scans only; empty for single-file analyses).",
    )


class ScannedArtifact(BaseModel):
    """One supply-chain artifact merged into a repository (directory) scan."""

    model_config = ConfigDict(frozen=True)

    path: str = Field(description="POSIX path relative to the scanned directory.")
    input_format: InputFormat
    package_count: int = Field(ge=0)
    roots: tuple[str, ...] = Field(
        default=(), description="Artifact sub-root node ids in the unified graph."
    )


class DependencyEdge(BaseModel):
    """A directed ``source depends on target`` relation."""

    model_config = ConfigDict(frozen=True)

    source: str
    target: str


class CriticalHub(BaseModel):
    """A highly connected node concentrating supply-chain risk."""

    model_config = ConfigDict(frozen=True)

    id: str
    name: str
    fan_in: int
    fan_out: int
    transitive_reach: int


class GraphSummary(BaseModel):
    """Graph-level blast-radius metrics."""

    model_config = ConfigDict(frozen=True)

    total_nodes: int
    total_edges: int
    root_count: int
    direct_count: int
    transitive_count: int
    max_depth: int
    unpinned_count: int
    critical_hubs: tuple[CriticalHub, ...]
    blast_radius_score: int = Field(ge=0, le=100)


class AnalyzeRequest(BaseModel):
    """Payload for ``POST /api/v1/analyze``."""

    model_config = ConfigDict(extra="forbid")

    content: str = Field(min_length=1, description="Raw lockfile/SBOM/Dockerfile.")
    input_format: InputFormat | None = Field(
        default=None, description="Explicit format; auto-detected when omitted."
    )
    filename: str | None = Field(default=None, max_length=255)


FindingCategory = Literal[
    "typosquatting",
    "ai_slopsquatting",
    "mutable_reference",
    "license_risk",
    "lockfile_signal",
    "registry_verification",
    "expired_suppression",
]
Severity = Literal["critical", "high", "medium", "low", "info"]
LicenseCategory = Literal[
    "permissive", "weak_copyleft", "copyleft", "source_available", "unknown"
]


class SecurityFinding(BaseModel):
    """A deterministic offline supply-chain risk finding."""

    model_config = ConfigDict(frozen=True)

    id: str = Field(description="Stable identifier: '<category>:<subject>'.")
    category: FindingCategory
    severity: Severity
    signal: str = Field(description="Detector signal that produced the finding.")
    package: str
    ecosystem: str
    node_id: str | None = Field(
        default=None, description="Graph node id; null for direct name checks."
    )
    title: str
    evidence: tuple[str, ...]
    remediation: str
    matched_package: str | None = Field(
        default=None, description="Trusted package the name imitates, if any."
    )
    distance: int | None = Field(
        default=None, ge=0, description="Damerau-Levenshtein distance, if any."
    )
    license_category: LicenseCategory | None = None
    import_status: ImportStatus | None = Field(
        default=None, description=_IMPORT_STATUS_DESCRIPTION
    )


class LicenseBreakdown(BaseModel):
    """Count of non-root nodes per SPDX license risk category."""

    model_config = ConfigDict(frozen=True)

    catalog_version: str = ""
    total: int = Field(default=0, ge=0)
    permissive: int = Field(default=0, ge=0)
    weak_copyleft: int = Field(default=0, ge=0)
    copyleft: int = Field(default=0, ge=0)
    source_available: int = Field(default=0, ge=0)
    unknown: int = Field(default=0, ge=0)


class VulnerabilityFinding(BaseModel):
    """An offline OSV advisory matched to a node, with its reachability."""

    model_config = ConfigDict(frozen=True)

    advisory_id: str = Field(description="OSV identifier, e.g. 'GHSA-xxxx-xxxx-xxxx'.")
    aliases: tuple[str, ...] = Field(description="Aliases such as CVE identifiers.")
    severity: Severity
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    node_id: str
    package_name: str
    ecosystem: str
    installed_version: str | None
    fixed_version: str | None = Field(
        description="Lowest release fixing this advisory above the installed one."
    )
    recommended_pin: str | None = Field(
        description="Exact pin clearing every fixable advisory for this package."
    )
    direct: bool
    reachability_paths: tuple[tuple[str, ...], ...] = Field(
        description="Shortest node-id paths 'root -> ... -> vulnerable' (bounded)."
    )
    shortest_depth: int | None = Field(default=None, ge=0)
    exposed_roots: tuple[str, ...] = ()
    summary: str
    remediation: str = ""
    references: tuple[str, ...] = ()
    import_status: ImportStatus | None = Field(
        default=None, description=_IMPORT_STATUS_DESCRIPTION
    )


class AnalyzeResponse(BaseModel):
    """Structured dependency graph analysis result."""

    model_config = ConfigDict(frozen=True)

    input_format: InputFormat
    filename: str | None
    roots: tuple[str, ...]
    nodes: tuple[DependencyNode, ...]
    edges: tuple[DependencyEdge, ...]
    summary: GraphSummary
    warnings: tuple[str, ...]
    findings: tuple[SecurityFinding, ...] = ()
    license_breakdown: LicenseBreakdown = Field(default_factory=LicenseBreakdown)
    vulnerabilities: tuple[VulnerabilityFinding, ...] = ()
    artifacts: tuple[ScannedArtifact, ...] = Field(
        default=(),
        description="Artifacts merged by a directory scan (empty for single files).",
    )


class SlopsquattingCheckRequest(BaseModel):
    """Payload for ``POST /api/v1/slopsquatting/check``."""

    model_config = ConfigDict(extra="forbid")

    ecosystem: str = Field(min_length=1, max_length=32, examples=["pypi"])
    packages: list[Annotated[str, Field(min_length=1, max_length=214)]] = Field(
        min_length=1, max_length=500, examples=[["reqeusts", "fastapi-jwt-helper"]]
    )


class PackageVerdict(BaseModel):
    """Offline verdict for a single package name."""

    model_config = ConfigDict(frozen=True)

    package: str
    normalized: str
    trusted: bool
    findings: tuple[SecurityFinding, ...]


class SlopsquattingCheckResponse(BaseModel):
    """Offline slopsquatting/typosquatting verdicts for a list of names."""

    model_config = ConfigDict(frozen=True)

    ecosystem: str
    catalog_version: str
    supported: bool = Field(
        description="Whether a trusted snapshot exists for this ecosystem."
    )
    results: tuple[PackageVerdict, ...]


class ScenarioSummary(BaseModel):
    """Metadata for a built-in demo scenario."""

    model_config = ConfigDict(frozen=True)

    id: str
    title: str
    description: str
    input_format: InputFormat
    filename: str
    highlights: tuple[str, ...]


class ScenarioListResponse(BaseModel):
    """List of built-in demo scenarios."""

    model_config = ConfigDict(frozen=True)

    scenarios: tuple[ScenarioSummary, ...]


class ScenarioDetailResponse(BaseModel):
    """A demo scenario with its raw input preview and full analysis."""

    model_config = ConfigDict(frozen=True)

    scenario: ScenarioSummary
    input_preview: str
    input_truncated: bool
    analysis: AnalyzeResponse


# --------------------------------------------------------------------------- #
# Snapshot persistence contracts
# --------------------------------------------------------------------------- #


class SnapshotCreateRequest(AnalyzeRequest):
    """Payload for ``POST /api/v1/snapshots``: an analyze request plus a label."""

    ref_label: str | None = Field(
        default=None,
        max_length=255,
        description="Optional branch, PR, or commit label (e.g. 'main', 'pr-42').",
    )


class SnapshotRecord(BaseModel):
    """Metadata of a persisted analysis snapshot."""

    model_config = ConfigDict(frozen=True)

    id: str
    payload_sha256: str = Field(min_length=64, max_length=64)
    input_format: InputFormat
    filename: str | None
    ref_label: str | None
    blast_radius_score: int = Field(ge=0, le=100)
    node_count: int = Field(ge=0)
    vulnerability_count: int = Field(ge=0)
    finding_count: int = Field(ge=0)
    created_at: str = Field(description="ISO-8601 UTC creation timestamp.")


class SnapshotDetailResponse(BaseModel):
    """A persisted snapshot together with its full stored analysis."""

    model_config = ConfigDict(frozen=True)

    snapshot: SnapshotRecord
    analysis: AnalyzeResponse
    deduplicated: bool = Field(
        default=False,
        description="True when an identical snapshot already existed and was reused.",
    )


class SnapshotListResponse(BaseModel):
    """Most recent persisted snapshots, newest first."""

    model_config = ConfigDict(frozen=True)

    snapshots: tuple[SnapshotRecord, ...]


# --------------------------------------------------------------------------- #
# Structural PR dependency diff contracts
# --------------------------------------------------------------------------- #


class DiffRequest(BaseModel):
    """Payload for ``POST /api/v1/diff``: inline payloads or stored snapshot ids."""

    model_config = ConfigDict(extra="forbid")

    base: AnalyzeRequest | None = None
    head: AnalyzeRequest | None = None
    base_snapshot_id: str | None = Field(default=None, max_length=64)
    head_snapshot_id: str | None = Field(default=None, max_length=64)


class PackageChange(BaseModel):
    """A package added to or removed from the dependency graph."""

    model_config = ConfigDict(frozen=True)

    name: str
    ecosystem: str
    versions: tuple[str, ...]
    direct: bool
    license: str | None
    license_category: LicenseCategory


VersionDirection = Literal["upgrade", "downgrade", "mixed", "unknown"]


class VersionChange(BaseModel):
    """A package present on both sides whose resolved version(s) changed."""

    model_config = ConfigDict(frozen=True)

    name: str
    ecosystem: str
    base_versions: tuple[str, ...]
    head_versions: tuple[str, ...]
    direct: bool
    direction: VersionDirection = Field(
        default="unknown",
        description="Ecosystem-aware move (PEP 440 / SemVer / Go): 'upgrade', "
        "'downgrade', 'mixed', or 'unknown' when versions cannot be ordered.",
    )


class LicenseChange(BaseModel):
    """A package whose SPDX license or license category drifted."""

    model_config = ConfigDict(frozen=True)

    name: str
    ecosystem: str
    base_license: str | None
    head_license: str | None
    base_category: LicenseCategory | None
    head_category: LicenseCategory
    change: Literal["changed", "added_non_permissive"]


class LicenseCategoryDelta(BaseModel):
    """Per-category ``head - base`` license breakdown deltas."""

    model_config = ConfigDict(frozen=True)

    total: int = 0
    permissive: int = 0
    weak_copyleft: int = 0
    copyleft: int = 0
    source_available: int = 0
    unknown: int = 0


class LicenseDrift(BaseModel):
    """License changes between base and head."""

    model_config = ConfigDict(frozen=True)

    changes: tuple[LicenseChange, ...]
    category_deltas: LicenseCategoryDelta


RiskVerdict = Literal["increased_risk", "reduced_risk", "unchanged"]


class BlastRadiusDelta(BaseModel):
    """Graph-level metric deltas and the overall deterministic verdict."""

    model_config = ConfigDict(frozen=True)

    base_score: int
    head_score: int
    score_delta: int
    total_nodes_delta: int
    unpinned_delta: int
    verdict: RiskVerdict


class SupplyDiffResponse(BaseModel):
    """Structural ``base`` vs ``head`` supply-chain diff for a pull request."""

    model_config = ConfigDict(frozen=True)

    added_packages: tuple[PackageChange, ...]
    removed_packages: tuple[PackageChange, ...]
    version_changes: tuple[VersionChange, ...]
    added_direct_count: int = Field(ge=0)
    added_transitive_count: int = Field(ge=0)
    introduced_vulnerabilities: tuple[VulnerabilityFinding, ...]
    resolved_vulnerabilities: tuple[VulnerabilityFinding, ...]
    introduced_findings: tuple[SecurityFinding, ...]
    resolved_findings: tuple[SecurityFinding, ...]
    license_drift: LicenseDrift
    blast_radius_delta: BlastRadiusDelta


# --------------------------------------------------------------------------- #
# What-If remediation simulation contracts
# --------------------------------------------------------------------------- #


WhatIfAction = Literal["pin_fixed_version", "relicense_permissive", "pin_digest"]


class RemediationToggle(BaseModel):
    """One remediation the user toggled on in the cockpit."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    action: WhatIfAction
    node_id: str = Field(min_length=1, max_length=512)


class WhatIfRequest(BaseModel):
    """Payload for ``POST /api/v1/whatif``: one input source plus toggles."""

    model_config = ConfigDict(extra="forbid")

    base: AnalyzeRequest | None = Field(
        default=None, description="Inline input; mutually exclusive with scenario."
    )
    scenario_id: str | None = Field(default=None, max_length=64)
    remediations: list[RemediationToggle] = Field(default_factory=list, max_length=500)


class RemediationOption(BaseModel):
    """A deterministic remediation the engine can simulate for one node."""

    model_config = ConfigDict(frozen=True)

    id: str = Field(description="Stable identifier: '<action>:<node_id>'.")
    action: WhatIfAction
    node_id: str
    package: str
    ecosystem: str
    title: str
    before: str = Field(description="Current version, license, or reference.")
    after: str = Field(description="Simulated version, license, or reference.")
    clears: tuple[str, ...] = Field(
        description="Advisory or finding ids this remediation targets."
    )


class WhatIfMetrics(BaseModel):
    """Cockpit telemetry for one analysis (or a signed delta between two)."""

    model_config = ConfigDict(frozen=True)

    blast_radius_score: int
    reachable_cves: int
    total_cves: int
    unpinned_count: int
    copyleft_count: int
    mutable_refs: int
    license_risks: int
    slopsquat_alerts: int
    findings: int


class WhatIfResponse(BaseModel):
    """Baseline vs simulated telemetry after applying the toggled remediations."""

    model_config = ConfigDict(frozen=True)

    options: tuple[RemediationOption, ...]
    applied: tuple[RemediationOption, ...]
    skipped: tuple[str, ...] = Field(
        description="Toggles that do not match any available remediation."
    )
    remediated_node_ids: tuple[str, ...]
    baseline: WhatIfMetrics
    simulated: WhatIfMetrics
    delta: WhatIfMetrics = Field(description="Signed 'simulated - baseline' values.")
    analysis: AnalyzeResponse = Field(description="Fully re-audited simulated graph.")


# --------------------------------------------------------------------------- #
# CI gate contracts
# --------------------------------------------------------------------------- #


GateName = Literal[
    "max_risk_score",
    "fail_on_slopsquat",
    "deny_licenses",
    "new_risk",
    "expired_suppressions",
]
GateVerdict = Literal["pass", "fail"]
GateMode = Literal["full", "new_only"]


class GateCheck(BaseModel):
    """Outcome of one configured CI gate."""

    model_config = ConfigDict(frozen=True)

    name: GateName
    passed: bool
    threshold: str = Field(description="Human-readable configured limit.")
    observed: str = Field(description="Human-readable observed value.")
    violations: tuple[str, ...] = ()


class GateReport(BaseModel):
    """Aggregate outcome of every configured CI gate."""

    model_config = ConfigDict(frozen=True)

    verdict: GateVerdict
    passed: bool
    checks: tuple[GateCheck, ...]
    mode: GateMode = Field(
        default="full",
        description="'new_only' when --fail-on-new-only gates only risk that is "
        "absent from the --base baseline.",
    )
    baseline_excluded: int = Field(
        default=0,
        ge=0,
        description="Pre-existing baseline CVEs/findings excluded from gating in "
        "'new_only' mode.",
    )


# --------------------------------------------------------------------------- #
# Risk suppression (OpenVEX / .supply-radar-ignore.yaml) contracts
# --------------------------------------------------------------------------- #


SuppressionSource = Literal["ignore_file", "openvex"]
SuppressionTarget = Literal["vulnerability", "finding", "license"]


class AppliedSuppression(BaseModel):
    """An active (non-expired) suppression that matched one reported item."""

    model_config = ConfigDict(frozen=True)

    rule_id: str = Field(description="Ignore-file entry id or OpenVEX statement id.")
    source: SuppressionSource
    origin: str = Field(description="File the suppression was loaded from.")
    target_kind: SuppressionTarget
    target_id: str = Field(description="Advisory id, finding id, or license subject.")
    package: str
    ecosystem: str
    node_id: str | None = None
    justification: str
    status: str | None = Field(
        default=None, description="OpenVEX status ('not_affected' or 'fixed')."
    )
    expires: str = Field(description="ISO-8601 UTC instant the suppression ends.")


class ExpiredSuppression(BaseModel):
    """A suppression whose TTL elapsed; it suppresses nothing and fails CI."""

    model_config = ConfigDict(frozen=True)

    rule_id: str
    source: SuppressionSource
    origin: str
    justification: str
    expires: str


class SuppressionReport(BaseModel):
    """Auditable outcome of applying every loaded suppression rule."""

    model_config = ConfigDict(frozen=True)

    as_of: str = Field(description="ISO-8601 UTC evaluation instant.")
    origins: tuple[str, ...]
    total_rules: int = Field(ge=0)
    active_rules: int = Field(ge=0)
    suppressed: tuple[AppliedSuppression, ...]
    expired: tuple[ExpiredSuppression, ...]
    unused_rules: tuple[str, ...] = Field(
        description="Active rule ids that matched nothing (stale-suppression hint)."
    )
