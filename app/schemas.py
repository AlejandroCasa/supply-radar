"""Pydantic v2 API contracts for SupplyRadar."""

from pydantic import BaseModel, ConfigDict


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
