"""Read-only MCP tool registry for SupplyRadar.

Every tool is deterministic, offline, and side-effect free. Snapshot lookups go
through :func:`supply_radar.persistence.store.read_only_snapshot`, which opens
SQLite in ``mode=ro`` and never creates or migrates the database file.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Final

from pydantic import BaseModel, ConfigDict, Field

from supply_radar.engine.diff import diff_analyses
from supply_radar.engine.models import MAX_INPUT_BYTES, InputFormat
from supply_radar.engine.service import analyze_content
from supply_radar.exporters.policy import (
    MAX_DENY_TERMS,
    MAX_TERM_CHARS,
    PolicyTarget,
    build_policy_config,
    render_policy,
)
from supply_radar.persistence.store import (
    SnapshotDatabaseMissingError,
    read_only_snapshot,
)
from supply_radar.schemas import AnalyzeResponse
from supply_radar.secops.slopsquatting import check_packages

JsonObject = dict[str, Any]
MAX_PACKAGES: Final = 500
READ_ONLY_ANNOTATIONS: Final[JsonObject] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

Content = Annotated[str, Field(min_length=1, max_length=MAX_INPUT_BYTES)]
SnapshotId = Annotated[str, Field(min_length=1, max_length=64)]
FileName = Annotated[str, Field(max_length=255)]


class ToolError(Exception):
    """A tool-level failure reported to the client as ``isError: true``."""


@dataclass(frozen=True, slots=True)
class ToolContext:
    """Server-scoped, read-only context available to tool handlers."""

    db_path: Path | None = None


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class AnalyzeArgs(_Args):
    """Arguments for ``analyze_supply_chain``."""

    content: Content = Field(description="Raw uv.lock/package-lock/SBOM/Dockerfile.")
    input_format: InputFormat | None = Field(
        default=None, description="Input format; auto-detected when omitted."
    )
    filename: FileName | None = Field(default=None, description="Filename hint.")


class DiffArgs(_Args):
    """Arguments for ``diff_lockfiles`` (one inline payload or snapshot per side)."""

    base_content: Content | None = None
    head_content: Content | None = None
    base_format: InputFormat | None = None
    head_format: InputFormat | None = None
    base_snapshot_id: SnapshotId | None = None
    head_snapshot_id: SnapshotId | None = None


class SlopsquatArgs(_Args):
    """Arguments for ``check_slopsquatting``."""

    ecosystem: str = Field(min_length=1, max_length=32, examples=["pypi"])
    packages: list[Annotated[str, Field(min_length=1, max_length=214)]] = Field(
        min_length=1, max_length=MAX_PACKAGES
    )


class PolicyArgs(_Args):
    """Arguments for ``export_policy``."""

    target: PolicyTarget = "rego"
    max_risk_score: int = Field(default=60, ge=0, le=100)
    fail_on_slopsquat: bool = True
    deny_licenses: (
        list[Annotated[str, Field(min_length=1, max_length=MAX_TERM_CHARS)]] | None
    ) = Field(default=None, max_length=MAX_DENY_TERMS)


# --------------------------------------------------------------------------- #
# Handlers
# --------------------------------------------------------------------------- #


def analysis_payload(analysis: AnalyzeResponse) -> JsonObject:
    """Project an analysis onto the MCP summary/graph/findings structure."""
    data = analysis.model_dump(mode="json")
    return {
        "input_format": data["input_format"],
        "filename": data["filename"],
        "summary": data["summary"],
        "graph": {
            "roots": data["roots"],
            "nodes": data["nodes"],
            "edges": data["edges"],
        },
        "findings": data["findings"],
        "vulnerabilities": data["vulnerabilities"],
        "license_breakdown": data["license_breakdown"],
        "warnings": data["warnings"],
    }


def analyze_supply_chain(args: AnalyzeArgs, _ctx: ToolContext) -> JsonObject:
    """Analyze one lockfile/SBOM/Dockerfile offline."""
    analysis = analyze_content(args.content, args.input_format, args.filename)
    return analysis_payload(analysis)


def _snapshot_analysis(snapshot_id: str, ctx: ToolContext) -> AnalyzeResponse:
    if ctx.db_path is None:
        raise ToolError("Snapshot lookups require a configured --db-path.")
    # Messages are returned to MCP clients: never echo host paths or SQLite
    # internals (the server-side traceback keeps the cause via ``from``).
    try:
        detail = read_only_snapshot(ctx.db_path, snapshot_id)
    except SnapshotDatabaseMissingError as exc:
        raise ToolError("Snapshot database not found.") from exc
    except sqlite3.Error as exc:
        raise ToolError("Snapshot database is unreadable.") from exc
    if detail is None:
        raise ToolError(f"Unknown snapshot '{snapshot_id}'.")
    return detail.analysis


def resolve_side(
    side: str,
    content: str | None,
    input_format: InputFormat | None,
    snapshot_id: str | None,
    ctx: ToolContext,
) -> AnalyzeResponse:
    """Resolve one diff side from exactly one inline payload or snapshot id."""
    if (content is None) == (snapshot_id is None):
        raise ToolError(
            f"Provide exactly one of '{side}_content' or '{side}_snapshot_id'."
        )
    if content is not None:
        return analyze_content(content, input_format, None)
    return _snapshot_analysis(str(snapshot_id), ctx)


def diff_lockfiles(args: DiffArgs, ctx: ToolContext) -> JsonObject:
    """Structurally diff base vs head (inline contents or read-only snapshots)."""
    base = resolve_side(
        "base", args.base_content, args.base_format, args.base_snapshot_id, ctx
    )
    head = resolve_side(
        "head", args.head_content, args.head_format, args.head_snapshot_id, ctx
    )
    return diff_analyses(base, head).model_dump(mode="json")


def check_slopsquatting(args: SlopsquatArgs, _ctx: ToolContext) -> JsonObject:
    """Check raw package names against the offline trusted registry snapshot."""
    return check_packages(args.ecosystem, args.packages).model_dump(mode="json")


def export_policy(args: PolicyArgs, _ctx: ToolContext) -> JsonObject:
    """Render a deterministic read-only policy bundle."""
    config = build_policy_config(
        args.max_risk_score, args.fail_on_slopsquat, args.deny_licenses
    )
    return {
        "target": args.target,
        "media_type": MEDIA_TYPES[args.target],
        "policy": render_policy(args.target, config),
    }


MEDIA_TYPES: Final[dict[str, str]] = {
    "rego": "text/x-rego",
    "ci-gates": "application/yaml",
    "aegis-companion": "application/yaml",
}


# --------------------------------------------------------------------------- #
# Registry
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """A registered read-only MCP tool."""

    name: str
    title: str
    description: str
    args_model: type[_Args]
    handler: Callable[[Any, ToolContext], JsonObject]

    def descriptor(self) -> JsonObject:
        """Return the ``tools/list`` entry for this tool."""
        return {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "inputSchema": self.args_model.model_json_schema(),
            "annotations": {"title": self.title, **READ_ONLY_ANNOTATIONS},
        }

    def call(self, arguments: JsonObject, ctx: ToolContext) -> JsonObject:
        """Validate ``arguments`` and run the handler."""
        return self.handler(self.args_model.model_validate(arguments), ctx)


TOOLS: Final[tuple[ToolSpec, ...]] = (
    ToolSpec(
        name="analyze_supply_chain",
        title="Analyze supply chain",
        description=(
            "Offline blast-radius analysis of a uv.lock, package-lock.json, "
            "CycloneDX JSON SBOM, or Dockerfile: summary, dependency graph, "
            "findings, OSV vulnerabilities, and license breakdown."
        ),
        args_model=AnalyzeArgs,
        handler=analyze_supply_chain,
    ),
    ToolSpec(
        name="diff_lockfiles",
        title="Diff lockfiles",
        description=(
            "Structural base-vs-head dependency diff (added/removed packages, "
            "introduced CVEs and findings, license drift). Each side is inline "
            "content or a stored snapshot id looked up read-only."
        ),
        args_model=DiffArgs,
        handler=diff_lockfiles,
    ),
    ToolSpec(
        name="check_slopsquatting",
        title="Check slopsquatting",
        description=(
            "Check package names for AI slopsquatting, typosquatting, and "
            "confusable names against the offline trusted registry snapshot."
        ),
        args_model=SlopsquatArgs,
        handler=check_slopsquatting,
    ),
    ToolSpec(
        name="export_policy",
        title="Export policy",
        description=(
            "Render a deterministic policy bundle: 'rego' (OPA policy for "
            "SupplyRadar JSON reports), 'ci-gates' (YAML thresholds), or "
            "'aegis-companion' (read-only Aegis-MCP gateway policy)."
        ),
        args_model=PolicyArgs,
        handler=export_policy,
    ),
)
TOOLS_BY_NAME: Final[dict[str, ToolSpec]] = {tool.name: tool for tool in TOOLS}
