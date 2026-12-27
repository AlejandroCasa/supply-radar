"""FastAPI entrypoint for SupplyRadar."""

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.types import ASGIApp

from supply_radar import __version__
from supply_radar.api import BODY_LIMITS
from supply_radar.api import router as api_router
from supply_radar.config import get_settings
from supply_radar.engine.models import InputFormat
from supply_radar.http_security import (
    BodySizeLimitMiddleware,
    SecurityHeadersMiddleware,
)
from supply_radar.mcp_http import router as mcp_router
from supply_radar.schemas import HealthResponse, ServiceMetaResponse

_APP_DIR = Path(__file__).resolve().parent
_TEMPLATES = Jinja2Templates(directory=str(_APP_DIR / "templates"))


class HardenedFastAPI(FastAPI):
    """FastAPI whose outermost ASGI layer stamps defensive response headers.

    Wrapping the full stack (outside Starlette's ``ServerErrorMiddleware``)
    guarantees the headers on every response, including unhandled ``500``s.
    """

    def build_middleware_stack(self) -> ASGIApp:
        return SecurityHeadersMiddleware(super().build_middleware_stack())


def create_app() -> FastAPI:
    """Build and configure the FastAPI application instance."""
    settings = get_settings()
    application = HardenedFastAPI(
        title=settings.app_name,
        version=__version__,
        description="Deterministic offline supply-chain SBOM & slopsquatting radar.",
    )
    application.add_middleware(
        BodySizeLimitMiddleware,
        limits=BODY_LIMITS,
        default_limit=settings.max_body_bytes,
    )
    application.include_router(api_router)
    application.include_router(mcp_router)
    application.mount(
        "/static",
        StaticFiles(directory=str(_APP_DIR / "static")),
        name="static",
    )

    @application.get("/healthz", response_model=HealthResponse)
    def healthz() -> HealthResponse:
        return HealthResponse(
            status="ok",
            service=settings.app_name,
            version=__version__,
            environment=settings.env,
        )

    @application.get("/api/v1/meta", response_model=ServiceMetaResponse)
    def meta() -> ServiceMetaResponse:
        return ServiceMetaResponse(
            service=settings.app_name,
            version=__version__,
            mode="offline-deterministic",
            supported_inputs=tuple(fmt.value for fmt in InputFormat),
        )

    @application.get("/", response_class=HTMLResponse)
    def index(request: Request) -> HTMLResponse:
        return _TEMPLATES.TemplateResponse(
            request=request,
            name="index.html",
            context={
                "app_name": settings.app_name,
                "version": __version__,
            },
        )

    return application


app = create_app()
