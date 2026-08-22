"""The report persistence boundary — mirrors `investigation_repository.py`.

`ReportService` depends on this interface only. Swapping
`InMemoryReportRepository` for a database-backed one later should not
require any change above this layer.
"""

from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod

from domain.report.models import SecurityReport
from repositories.sqlite_store import SqliteStore
from utils.clock import Clock, SystemClock


class ReportRepository(ABC):
    @abstractmethod
    async def create(self, report: SecurityReport) -> SecurityReport:
        raise NotImplementedError

    @abstractmethod
    async def get(self, report_id: str) -> SecurityReport | None:
        raise NotImplementedError

    @abstractmethod
    async def list(self) -> list[SecurityReport]:
        raise NotImplementedError


class InMemoryReportRepository(ReportRepository):
    """A process-local dict. Fine for this milestone; gone the moment the process restarts.

    Intentionally the only implementation for now, same rationale as
    `InMemoryInvestigationRepository` — a real one (Postgres, etc.) can
    replace it later without touching anything above this layer.
    """

    def __init__(self) -> None:
        self._store: dict[str, SecurityReport] = {}
        self._order: list[str] = []
        self._lock = asyncio.Lock()

    async def create(self, report: SecurityReport) -> SecurityReport:
        async with self._lock:
            if report.metadata.report_id not in self._store:
                self._order.append(report.metadata.report_id)
            self._store[report.metadata.report_id] = report
        return report

    async def get(self, report_id: str) -> SecurityReport | None:
        return self._store.get(report_id)

    async def list(self) -> list[SecurityReport]:
        # Most recently generated first — what a "Reports" library should show.
        return [self._store[report_id] for report_id in reversed(self._order)]


class SqliteReportRepository(ReportRepository):
    """Durable report storage — same shape and rationale as
    `SqliteInvestigationRepository`, keyed by `metadata.report_id`."""

    _COLLECTION = "report"

    def __init__(self, store: SqliteStore, clock: Clock | None = None) -> None:
        self._store = store
        self._clock = clock or SystemClock()

    async def create(self, report: SecurityReport) -> SecurityReport:
        await self._store.put(
            self._COLLECTION,
            report.metadata.report_id,
            report.model_dump_json(),
            timestamp=self._clock.now().isoformat(),
        )
        return report

    async def get(self, report_id: str) -> SecurityReport | None:
        payload = await self._store.get(self._COLLECTION, report_id)
        return None if payload is None else SecurityReport.model_validate_json(payload)

    async def list(self) -> list[SecurityReport]:
        payloads = await self._store.list(self._COLLECTION)
        return [SecurityReport.model_validate_json(payload) for payload in payloads]
