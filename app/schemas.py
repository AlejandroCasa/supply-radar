"""Pydantic v2 API contracts for SupplyRadar."""

from pydantic import BaseModel, ConfigDict, Field

from app.engine.models import InputFormat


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
