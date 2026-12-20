"""Pydantic v2 API contracts for SupplyRadar."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from supply_radar.engine.models import InputFormat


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
    "typosquatting", "ai_slopsquatting", "mutable_reference", "license_risk"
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
