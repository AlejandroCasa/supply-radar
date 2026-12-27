"""Typed runtime settings for SupplyRadar."""

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from supply_radar.engine.models import MAX_INPUT_BYTES

# JSON string escaping can inflate raw lockfile content, so request envelopes
# are allowed 4x the engine's content cap.
DEFAULT_MAX_BODY_BYTES = MAX_INPUT_BYTES * 4


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    app_name: str = "SupplyRadar"
    env: str = "development"
    port: int = 8082
    db_path: str = "supply_radar.db"
    # Optional local overrides for ``supply-radar check`` (never fetched).
    osv_bundle: str | None = None
    trusted_catalog: str | None = None
    # Streaming byte cap for POST/PUT/PATCH bodies on routes without a dedicated
    # limit (``SUPPLY_MAX_BODY_BYTES``); enforced by the pure ASGI body guard.
    max_body_bytes: int = Field(default=DEFAULT_MAX_BODY_BYTES, gt=0)

    model_config = SettingsConfigDict(
        env_prefix="SUPPLY_",
        env_file=".env",
        extra="ignore",
    )


def get_settings() -> Settings:
    """Return an instantiated settings object."""
    return Settings()
