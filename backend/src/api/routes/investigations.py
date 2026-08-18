"""The investigation endpoints — the entire public surface of the investigation pipeline.

Both routes are thin: parse input, call `InvestigationService`, serialize
the result. No provider-specific or model-specific logic lives here, and
none should ever be added here — see `services/investigation/orchestrator.py`
for the pipeline itself.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, status

from api.schemas.errors import ErrorResponse
from api.schemas.investigation import (
    InvestigationListItemSchema,
    InvestigationRequest,
    InvestigationResultSchema,
    to_api_list_item,
    to_api_result,
)
from app.dependencies import get_investigation_service
from services.investigation.orchestrator import InvestigationService

router = APIRouter(prefix="/investigations", tags=["investigations"])

_ERROR_RESPONSES: dict[int | str, dict[str, Any]] = {
    400: {"model": ErrorResponse, "description": "The supplied URL is invalid."},
    422: {"model": ErrorResponse, "description": "The request body failed validation."},
    500: {"model": ErrorResponse, "description": "The investigation pipeline failed."},
}


@router.post(
    "",
    response_model=InvestigationResultSchema,
    response_model_exclude_none=True,
    status_code=status.HTTP_201_CREATED,
    summary="Investigate a URL",
    description=(
        "Runs the full investigation pipeline for a URL — normalization, enrichment, "
        "infrastructure graph construction, semantic and graph analysis, fusion, and "
        "finding generation — and returns the completed result synchronously.\n\n"
        "Every provider and model in this build is a deterministic mock (see `isMock` on "
        "the response); the pipeline shape and API contract are what's real."
    ),
    responses={**_ERROR_RESPONSES, 201: {"description": "The completed investigation result."}},
)
async def create_investigation(
    request: InvestigationRequest,
    investigation_service: InvestigationService = Depends(get_investigation_service),
) -> InvestigationResultSchema:
    result = await investigation_service.investigate(request.url)
    return to_api_result(result)


@router.get(
    "",
    response_model=list[InvestigationListItemSchema],
    summary="List investigation history",
    description=(
        "Every tracked investigation (queued/running/completed/failed) this process has run, most "
        "recent first. Compact by design — never the graph or findings payload; fetch "
        "`GET /investigations/{id}` for the full result once the user opens one."
    ),
)
async def list_investigations(
    investigation_service: InvestigationService = Depends(get_investigation_service),
) -> list[InvestigationListItemSchema]:
    investigations = await investigation_service.list_investigations()
    return [to_api_list_item(i) for i in investigations]


@router.get(
    "/{investigation_id}",
    response_model=InvestigationResultSchema,
    response_model_exclude_none=True,
    summary="Get a previously completed investigation",
    description="Looks up a completed investigation by id from the investigation repository.",
    responses={
        404: {"model": ErrorResponse, "description": "No investigation exists with that id."},
        200: {"description": "The investigation result."},
    },
)
async def get_investigation(
    investigation_id: str,
    investigation_service: InvestigationService = Depends(get_investigation_service),
) -> InvestigationResultSchema:
    result = await investigation_service.get(investigation_id)
    return to_api_result(result)
