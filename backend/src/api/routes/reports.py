"""The report endpoints.

Deliberately not scoped under a single `/reports` prefix: report
*generation* is a sub-resource of an investigation
(`POST /investigations/{id}/reports`), while a generated report has its own
identity and lifecycle (`GET /reports/{id}`, `.../download`, `GET /reports`
for the library view) — see `domain/report/models.py`'s module docstring
for why `SecurityReport` is a separate aggregate from `InvestigationResult`.

Every route is thin: parse input, call `ReportService`, serialize the
result. No PDF-layout or template logic lives here — see
`services/report/builder.py` and `services/report/pdf_renderer.py`.
"""

from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, Response, status

from api.schemas.errors import ErrorResponse
from api.schemas.report import (
    ReportSummarySchema,
    SecurityReportSchema,
    to_api_report,
    to_api_report_summary,
)
from app.dependencies import get_report_service
from services.report.service import ReportService

router = APIRouter(tags=["reports"])

_UNSAFE_FILENAME_CHARS = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_filename(domain: str) -> str:
    """Never interpolate an untrusted string into an HTTP header verbatim.

    `domain` already comes from a normalized, validated URL by this point,
    but a `Content-Disposition` header is exactly the kind of place a stray
    quote or newline would matter — so this is defense in depth, not a
    workaround for a known bad value.
    """
    cleaned = _UNSAFE_FILENAME_CHARS.sub("-", domain).strip("-")
    return cleaned or "report"


_NOT_FOUND_RESPONSES: dict[int | str, dict[str, Any]] = {
    404: {"model": ErrorResponse, "description": "No investigation or report exists with that id."},
}


@router.post(
    "/investigations/{investigation_id}/reports",
    response_model=SecurityReportSchema,
    response_model_exclude_none=True,
    status_code=status.HTTP_201_CREATED,
    summary="Generate a security report for a completed investigation",
    description=(
        "Builds a `SecurityReport` from the investigation's own structured result — no network "
        "requests, no model inference, no LLM calls — and persists it. Generation is synchronous; "
        "the completed report is returned directly."
    ),
    responses={**_NOT_FOUND_RESPONSES, 201: {"description": "The generated report."}},
)
async def generate_report(
    investigation_id: str,
    report_service: ReportService = Depends(get_report_service),
) -> SecurityReportSchema:
    report = await report_service.generate(investigation_id)
    return to_api_report(report)


@router.get(
    "/reports",
    response_model=list[ReportSummarySchema],
    summary="List generated reports",
    description="Most recently generated first. Backed by an in-memory repository — see `backend/README.md`.",
)
async def list_reports(report_service: ReportService = Depends(get_report_service)) -> list[ReportSummarySchema]:
    reports = await report_service.list()
    return [to_api_report_summary(report) for report in reports]


@router.get(
    "/reports/{report_id}",
    response_model=SecurityReportSchema,
    response_model_exclude_none=True,
    summary="Get a previously generated report",
    description="The full structured report — what the report preview page renders.",
    responses={**_NOT_FOUND_RESPONSES, 200: {"description": "The report."}},
)
async def get_report(
    report_id: str,
    report_service: ReportService = Depends(get_report_service),
) -> SecurityReportSchema:
    report = await report_service.get(report_id)
    return to_api_report(report)


@router.get(
    "/reports/{report_id}/download",
    summary="Download a report as PDF",
    description=(
        "Streams the rendered PDF from memory — never a filesystem path, so there is no report "
        "id -> file path construction to get wrong."
    ),
    responses={**_NOT_FOUND_RESPONSES, 200: {"content": {"application/pdf": {}}, "description": "The PDF file."}},
)
async def download_report(
    report_id: str,
    report_service: ReportService = Depends(get_report_service),
) -> Response:
    report = await report_service.get(report_id)
    pdf_bytes = await report_service.render_pdf(report_id)
    filename = f"phishscan-report-{_safe_filename(report.metadata.domain)}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
