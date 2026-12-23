"""Typed runtime settings for SupplyRadar."""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    app_name: str = "SupplyRadar"
    env: str = "development"
    port: int = 8082
    db_path: str = "supply_radar.db"
    # Optional local overrides for ``supply-radar check`` (never fetched).
    osv_bundle: str | None = None
    trusted_catalog: str | None = None

    model_config = SettingsConfigDict(
        env_prefix="SUPPLY_",
        env_file=".env",
        extra="ignore",
    )


def get_settings() -> Settings:
    """Return an instantiated settings object."""
    return Settings()
