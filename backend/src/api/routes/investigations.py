"""The investigation endpoints — the entire public surface of the investigation pipeline.

Every route here is thin: parse input, call `InvestigationService` (and,
for comparison, the pure `compare_investigations` domain function),
serialize the result. No provider-specific or model-specific logic lives
here, and none should ever be added here — see
`services/investigation/orchestrator.py` for the pipeline itself and
`domain/investigation/comparison.py` for the comparison logic.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, status

from api.schemas.comparison import InvestigationComparisonSchema, to_api_comparison
from api.schemas.errors import ErrorResponse
from api.schemas.investigation import (
    InvestigationListItemSchema,
    InvestigationRequest,
    InvestigationResultSchema,
    to_api_list_item,
    to_api_result,
)
from app.dependencies import get_investigation_service
from domain.investigation.comparison import compare_investigations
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
        "Enrichment runs against real providers (DNS, RDAP, live TLS, certificate "
        "transparency, ASN); `enrichmentProvenance` on the response reports whether "
        "the evidence returned was actually observed. Detection is heuristic and not "
        "a validated production model — `modelStatus` reports that separately."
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
    # Same omit-don't-null policy as every other investigation route above.
    # A queued/running/failed record has no result yet, so `verdict` and
    # `riskScore` are genuinely absent for it — without this they serialized
    # as explicit `null`s, which the frontend's contract (see
    # `investigationListItemSchema` in `src/types/schemas.ts`, where both are
    # `.optional()`) rejects, failing the *entire* history list rather than
    # the one entry. One failed investigation would blank out history.
    response_model_exclude_none=True,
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


@router.get(
    "/{investigation_id}/compare/{other_id}",
    response_model=InvestigationComparisonSchema,
    response_model_exclude_none=True,
    summary="Compare two investigations of the same target",
    description=(
        "Deterministically diffs the infrastructure graphs of two completed investigations — "
        "added/removed/unchanged nodes and edges, compared by canonical id, never by label. "
        "Both investigations must be of the same target domain; comparing two different domains "
        "is rejected, never silently performed. This reports observed infrastructure "
        "differences only — it never characterizes a change as malicious."
    ),
    responses={
        400: {
            "model": ErrorResponse,
            "description": "The two investigations are not of the same target domain.",
        },
        404: {"model": ErrorResponse, "description": "One or both investigations do not exist."},
        200: {"description": "The investigation comparison."},
    },
)
async def compare_investigation(
    investigation_id: str,
    other_id: str,
    investigation_service: InvestigationService = Depends(get_investigation_service),
) -> InvestigationComparisonSchema:
    a = await investigation_service.get(investigation_id)
    b = await investigation_service.get(other_id)
    comparison = compare_investigations(a, b)
    return to_api_comparison(comparison)
