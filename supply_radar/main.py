"""FastAPI entrypoint for SupplyRadar."""

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from supply_radar import __version__
from supply_radar.api import body_size_guard
from supply_radar.api import router as api_router
from supply_radar.config import get_settings
from supply_radar.mcp_http import router as mcp_router
from supply_radar.schemas import HealthResponse, ServiceMetaResponse

_APP_DIR = Path(__file__).resolve().parent
_TEMPLATES = Jinja2Templates(directory=str(_APP_DIR / "templates"))


def create_app() -> FastAPI:
    """Build and configure the FastAPI application instance."""
    settings = get_settings()
    application = FastAPI(
        title=settings.app_name,
        version=__version__,
        description="Deterministic offline supply-chain SBOM & slopsquatting radar.",
    )
    application.middleware("http")(body_size_guard)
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
            supported_inputs=(
                "uv.lock",
                "package-lock.json",
                "cyclonedx-json",
                "Dockerfile",
            ),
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
