"""Liveness/readiness endpoint — what a container health check and an uptime monitor both hit."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from api.schemas.health import HealthResponse
from config.settings import Settings, get_settings

router = APIRouter(tags=["health"])

_VERSION = "0.1.0"


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Service health",
    description=(
        "Returns service status, environment, version, and the enrichment mode "
        "('mock' fabricates infrastructure evidence; 'real' observes it). Used by "
        "container/orchestrator health checks."
    ),
)
async def get_health(settings: Settings = Depends(get_settings)) -> HealthResponse:
    return HealthResponse(
        status="ok",
        environment=settings.environment,
        version=_VERSION,
        enrichment_mode=settings.enrichment_mode,
    )
