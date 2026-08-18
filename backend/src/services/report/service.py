"""Orchestrates report generation — the service the API routes call.

Mirrors `services.investigation.orchestrator.InvestigationService`'s shape:
a thin coordinator over already-separated pieces (`ReportBuilder`,
`PdfRenderer`, `ReportRepository`), so the API layer stays a pure
parse/call/serialize shim — see `api/routes/reports.py`.
"""

from __future__ import annotations

import logging

from domain.errors import ReportGenerationFailedError, ReportNotFoundError
from domain.report.models import SecurityReport
from repositories.report_repository import ReportRepository
from services.investigation.orchestrator import InvestigationService
from services.report.builder import ReportBuilder
from services.report.pdf_renderer import PdfRenderer

logger = logging.getLogger("phishscan.report")


class ReportService:
    def __init__(
        self,
        investigation_service: InvestigationService,
        report_builder: ReportBuilder,
        report_repository: ReportRepository,
        pdf_renderer: PdfRenderer,
    ) -> None:
        self._investigation_service = investigation_service
        self._report_builder = report_builder
        self._report_repository = report_repository
        self._pdf_renderer = pdf_renderer

    async def generate(self, investigation_id: str) -> SecurityReport:
        """Build and persist a report for a completed investigation.

        Raises `InvestigationNotFoundError` (via `InvestigationService.get`)
        if the investigation doesn't exist or hasn't completed — the same
        error a direct `GET /investigations/{id}` would raise. Re-generating
        for an investigation that already has a report overwrites it with
        an equivalent one (deterministic: same investigation, same builder
        output, modulo `generated_at`).
        """
        investigation = await self._investigation_service.get(investigation_id)
        try:
            report = self._report_builder.build(investigation)
        except Exception as exc:
            logger.error("report build failure", extra={"investigation_id": investigation_id}, exc_info=True)
            # Deliberately generic — see orchestrator.py's identical
            # rationale: this message reaches the API response verbatim, so
            # it must never echo `str(exc)`. The full exception is logged above.
            raise ReportGenerationFailedError(
                "The report could not be generated due to an internal error."
            ) from exc
        return await self._report_repository.create(report)

    async def get(self, report_id: str) -> SecurityReport:
        report = await self._report_repository.get(report_id)
        if report is None:
            raise ReportNotFoundError(f"No report found with id '{report_id}'.")
        return report

    async def list(self) -> list[SecurityReport]:
        return await self._report_repository.list()

    async def render_pdf(self, report_id: str) -> bytes:
        report = await self.get(report_id)
        try:
            return self._pdf_renderer.render(report)
        except Exception as exc:
            logger.error("PDF rendering failure", extra={"report_id": report_id}, exc_info=True)
            raise ReportGenerationFailedError(
                "The report PDF could not be generated due to an internal error."
            ) from exc
