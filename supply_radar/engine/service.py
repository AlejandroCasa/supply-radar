"""High-level analysis facade used by the HTTP API and future CLI/MCP layers."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from supply_radar.engine.graph import analyze_graph
from supply_radar.engine.models import InputFormat
from supply_radar.engine.parsers import parse_supply_input
from supply_radar.engine.repository import parse_repository
from supply_radar.engine.scenarios import SCENARIOS, Scenario, get_scenario
from supply_radar.schemas import (
    AnalyzeResponse,
    ScenarioDetailResponse,
    ScenarioListResponse,
    ScenarioSummary,
)
from supply_radar.secops.audit import DEFAULT_CATALOGS, AuditCatalogs, audit_analysis
from supply_radar.secops.import_reachability import SourceImports

PREVIEW_CHARS = 8_000


def analyze_content(
    content: str,
    input_format: InputFormat | None = None,
    filename: str | None = None,
    catalogs: AuditCatalogs = DEFAULT_CATALOGS,
    source_imports: SourceImports | None = None,
) -> AnalyzeResponse:
    """Parse ``content`` offline and return its blast-radius and risk analysis.

    ``catalogs`` optionally overrides the bundled OSV / trusted catalogs with
    pre-loaded local bundles; the default keeps every call fully offline.
    ``source_imports`` (from :func:`scan_source_dir`) enables import-level
    reachability tagging of findings.
    """
    parsed = parse_supply_input(content, input_format, filename)
    return audit_analysis(analyze_graph(parsed, filename), catalogs, source_imports)


def analyze_directory(
    path: str | Path,
    catalogs: AuditCatalogs = DEFAULT_CATALOGS,
    source_imports: SourceImports | None = None,
) -> AnalyzeResponse:
    """Discover every artifact under ``path`` and audit one unified graph.

    Shared by the CLI (``supply-radar check <dir>``) and any future API/MCP
    surface so discovery and merge logic live in exactly one place. Raises
    :class:`~supply_radar.engine.repository.RepositoryScanError` (a
    ``SupplyParseError``) when the directory holds no supported artifact.
    """
    repository = parse_repository(Path(path))
    analysis = analyze_graph(repository.graph, repository.root.name or None)
    analysis = analysis.model_copy(update={"artifacts": repository.artifacts})
    return audit_analysis(analysis, catalogs, source_imports)


def scenario_summary(scenario: Scenario) -> ScenarioSummary:
    """Project a scenario onto its public metadata model."""
    return ScenarioSummary(
        id=scenario.id,
        title=scenario.title,
        description=scenario.description,
        input_format=scenario.input_format,
        filename=scenario.filename,
        highlights=scenario.highlights,
    )


def list_scenarios() -> ScenarioListResponse:
    """List every built-in demo scenario."""
    return ScenarioListResponse(scenarios=tuple(scenario_summary(s) for s in SCENARIOS))


def scenario_detail(scenario_id: str) -> ScenarioDetailResponse | None:
    """Analyze a built-in scenario, or return ``None`` when it is unknown."""
    scenario = get_scenario(scenario_id)
    if scenario is None:
        return None
    return _cached_detail(scenario)


@lru_cache(maxsize=len(SCENARIOS))
def _cached_detail(scenario: Scenario) -> ScenarioDetailResponse:
    return ScenarioDetailResponse(
        scenario=scenario_summary(scenario),
        input_preview=scenario.content[:PREVIEW_CHARS],
        input_truncated=len(scenario.content) > PREVIEW_CHARS,
        analysis=analyze_content(
            scenario.content, scenario.input_format, scenario.filename
        ),
    )
