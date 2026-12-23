"""Versioned supply-chain analysis HTTP API (``/api/v1``)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from functools import lru_cache
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import JSONResponse

from supply_radar.config import get_settings
from supply_radar.engine.diff import diff_analyses
from supply_radar.engine.models import (
    MAX_INPUT_BYTES,
    SupplyInputTooLargeError,
    SupplyParseError,
)
from supply_radar.engine.service import analyze_content, list_scenarios, scenario_detail
from supply_radar.engine.whatif import simulate_whatif
from supply_radar.mcp_http import MCP_PATH
from supply_radar.mcp_server import MAX_MESSAGE_BYTES
from supply_radar.persistence.store import SnapshotStore
from supply_radar.schemas import (
    AnalyzeRequest,
    AnalyzeResponse,
    DiffRequest,
    ScenarioDetailResponse,
    ScenarioListResponse,
    SlopsquattingCheckRequest,
    SlopsquattingCheckResponse,
    SnapshotCreateRequest,
    SnapshotDetailResponse,
    SnapshotListResponse,
    SupplyDiffResponse,
    WhatIfRequest,
    WhatIfResponse,
)
from supply_radar.secops.slopsquatting import check_packages

ANALYZE_PATH = "/api/v1/analyze"
SNAPSHOTS_PATH = "/api/v1/snapshots"
DIFF_PATH = "/api/v1/diff"
WHATIF_PATH = "/api/v1/whatif"
# JSON string escaping can inflate the raw content, so the envelope cap is
# deliberately looser than the content cap enforced by the engine.
MAX_BODY_BYTES = MAX_INPUT_BYTES * 4
# A diff carries two inline payloads (base and head).
MAX_DIFF_BODY_BYTES = MAX_BODY_BYTES * 2
BODY_LIMITS: dict[str, int] = {
    ANALYZE_PATH: MAX_BODY_BYTES,
    SNAPSHOTS_PATH: MAX_BODY_BYTES,
    DIFF_PATH: MAX_DIFF_BODY_BYTES,
    WHATIF_PATH: MAX_BODY_BYTES,
    MCP_PATH: MAX_MESSAGE_BYTES,
}
_ANALYZE_ERRORS: dict[int | str, dict[str, str]] = {
    400: {"description": "Malformed input"},
    413: {"description": "Too large"},
}

router = APIRouter(prefix="/api/v1", tags=["supply-chain"])


@router.get("/scenarios", response_model=ScenarioListResponse)
def get_scenarios() -> ScenarioListResponse:
    """List the built-in offline demo scenarios."""
    return list_scenarios()


@router.get("/scenarios/{scenario_id}", response_model=ScenarioDetailResponse)
def get_scenario_detail(scenario_id: str) -> ScenarioDetailResponse:
    """Analyze a built-in scenario and return its graph and input preview."""
    detail = scenario_detail(scenario_id)
    if detail is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Unknown scenario '{scenario_id}'.",
        )
    return detail


@lru_cache(maxsize=8)
def _store_for(db_path: str) -> SnapshotStore:
    return SnapshotStore(db_path)


def get_snapshot_store() -> SnapshotStore:
    """FastAPI dependency returning the configured SQLite WAL snapshot store."""
    return _store_for(get_settings().db_path)


StoreDep = Annotated[SnapshotStore, Depends(get_snapshot_store)]


def analyze_or_http(payload: AnalyzeRequest) -> AnalyzeResponse:
    """Analyze ``payload``, mapping engine errors onto HTTP 400/413."""
    try:
        return analyze_content(payload.content, payload.input_format, payload.filename)
    except SupplyInputTooLargeError as exc:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail=str(exc)
        ) from exc
    except SupplyParseError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
        ) from exc


def _not_found(snapshot_id: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Unknown snapshot '{snapshot_id}'.",
    )


@router.post("/analyze", response_model=AnalyzeResponse, responses=_ANALYZE_ERRORS)
def analyze(payload: AnalyzeRequest) -> AnalyzeResponse:
    """Parse and analyze a lockfile, SBOM, or Dockerfile fully offline."""
    return analyze_or_http(payload)


@router.post(
    "/snapshots",
    response_model=SnapshotDetailResponse,
    status_code=status.HTTP_201_CREATED,
    responses=_ANALYZE_ERRORS,
    tags=["persistence"],
)
def create_snapshot(
    payload: SnapshotCreateRequest, store: StoreDep
) -> SnapshotDetailResponse:
    """Analyze an input and persist it (deduplicated by SHA-256 and label)."""
    analysis = analyze_or_http(payload)
    return store.save_snapshot(payload.content, analysis, ref_label=payload.ref_label)


@router.get("/snapshots", response_model=SnapshotListResponse, tags=["persistence"])
def get_snapshots(
    store: StoreDep, limit: Annotated[int, Query(ge=1, le=500)] = 50
) -> SnapshotListResponse:
    """List the most recent stored snapshots, newest first."""
    return SnapshotListResponse(snapshots=store.list_snapshots(limit))


@router.get(
    "/snapshots/{snapshot_id}",
    response_model=SnapshotDetailResponse,
    responses={404: {"description": "Unknown snapshot"}},
    tags=["persistence"],
)
def get_snapshot(snapshot_id: str, store: StoreDep) -> SnapshotDetailResponse:
    """Return a stored snapshot and its full analysis."""
    detail = store.get_snapshot(snapshot_id)
    if detail is None:
        raise _not_found(snapshot_id)
    return detail


def resolve_side(
    side: str,
    inline: AnalyzeRequest | None,
    snapshot_id: str | None,
    store: SnapshotStore,
) -> AnalyzeResponse:
    """Resolve one diff side from exactly one inline payload or snapshot id."""
    if (inline is None) == (snapshot_id is None):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Provide exactly one of '{side}' or '{side}_snapshot_id'.",
        )
    if inline is not None:
        return analyze_or_http(inline)
    detail = store.get_snapshot(str(snapshot_id))
    if detail is None:
        raise _not_found(str(snapshot_id))
    return detail.analysis


@router.post(
    "/diff",
    response_model=SupplyDiffResponse,
    responses={**_ANALYZE_ERRORS, 404: {"description": "Unknown snapshot"}},
    tags=["persistence"],
)
def diff(payload: DiffRequest, store: StoreDep) -> SupplyDiffResponse:
    """Structurally diff ``base`` vs ``head`` (inline payloads or snapshots)."""
    base = resolve_side("base", payload.base, payload.base_snapshot_id, store)
    head = resolve_side("head", payload.head, payload.head_snapshot_id, store)
    return diff_analyses(base, head)


def resolve_whatif_source(payload: WhatIfRequest) -> AnalyzeResponse:
    """Resolve the What-If baseline from an inline input or a built-in scenario."""
    if (payload.base is None) == (payload.scenario_id is None):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Provide exactly one of 'base' or 'scenario_id'.",
        )
    if payload.base is not None:
        return analyze_or_http(payload.base)
    detail = scenario_detail(str(payload.scenario_id))
    if detail is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Unknown scenario '{payload.scenario_id}'.",
        )
    return detail.analysis


@router.post(
    "/whatif",
    response_model=WhatIfResponse,
    responses={**_ANALYZE_ERRORS, 404: {"description": "Unknown scenario"}},
    tags=["remediation"],
)
def whatif(payload: WhatIfRequest) -> WhatIfResponse:
    """Simulate toggled remediations and return exact before/after telemetry."""
    baseline = resolve_whatif_source(payload)
    return simulate_whatif(baseline, payload.remediations)


@router.post(
    "/slopsquatting/check",
    response_model=SlopsquattingCheckResponse,
    tags=["secops"],
)
def check_slopsquatting(
    payload: SlopsquattingCheckRequest,
) -> SlopsquattingCheckResponse:
    """Check package names against the offline trusted registry snapshot."""
    return check_packages(payload.ecosystem, payload.packages)


def _declared_length(request: Request) -> int | None:
    raw = request.headers.get("content-length")
    if raw is None or not raw.isdigit():
        return None
    return int(raw)


async def body_size_guard(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    """Reject oversized analyze/snapshot/diff/MCP bodies before they are read."""
    limit = BODY_LIMITS.get(request.url.path)
    declared = _declared_length(request)
    if limit is not None and (declared or 0) > limit:
        return JSONResponse(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            content={"detail": f"Request body exceeds {limit} bytes."},
        )
    return await call_next(request)
