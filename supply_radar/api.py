"""Versioned supply-chain analysis HTTP API (``/api/v1``)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from fastapi import APIRouter, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse

from supply_radar.engine.models import (
    MAX_INPUT_BYTES,
    SupplyInputTooLargeError,
    SupplyParseError,
)
from supply_radar.engine.service import analyze_content, list_scenarios, scenario_detail
from supply_radar.schemas import (
    AnalyzeRequest,
    AnalyzeResponse,
    ScenarioDetailResponse,
    ScenarioListResponse,
    SlopsquattingCheckRequest,
    SlopsquattingCheckResponse,
)
from supply_radar.secops.slopsquatting import check_packages

ANALYZE_PATH = "/api/v1/analyze"
# JSON string escaping can inflate the raw content, so the envelope cap is
# deliberately looser than the content cap enforced by the engine.
MAX_BODY_BYTES = MAX_INPUT_BYTES * 4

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


@router.post(
    "/analyze",
    response_model=AnalyzeResponse,
    responses={
        400: {"description": "Malformed input"},
        413: {"description": "Too large"},
    },
)
def analyze(payload: AnalyzeRequest) -> AnalyzeResponse:
    """Parse and analyze a lockfile, SBOM, or Dockerfile fully offline."""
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
    """Reject oversized analyze bodies before they are read into memory."""
    declared = _declared_length(request)
    if request.url.path == ANALYZE_PATH and (declared or 0) > MAX_BODY_BYTES:
        return JSONResponse(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            content={"detail": f"Request body exceeds {MAX_BODY_BYTES} bytes."},
        )
    return await call_next(request)
