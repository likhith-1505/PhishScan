"""Durability tests for the SQLite-backed repositories.

The point of these is the property the in-memory implementation cannot
provide: a record written by one repository instance is still there after
that instance is gone — which is what "history survives a restart" means.
Each test uses its own `tmp_path` database, so nothing here touches a
developer's real `var/phishscan.db`.
"""

from __future__ import annotations

import asyncio
import sqlite3
from datetime import UTC, datetime

import pytest

from domain.investigation.enums import InvestigationStatus
from domain.investigation.models import Investigation
from domain.investigation.url import NormalizedUrl
from repositories.investigation_repository import SqliteInvestigationRepository
from repositories.report_repository import SqliteReportRepository
from repositories.sqlite_store import SqliteStore
from services.investigation.orchestrator import InvestigationService
from services.report.builder import ReportBuilder
from tests.conftest import LEGITIMATE_HOSTNAME, PHISHING_HOSTNAME


def _url(hostname: str) -> NormalizedUrl:
    return NormalizedUrl(
        original=f"https://{hostname}",
        scheme="https",
        hostname=hostname,
        port=None,
        path="",
        query=None,
        canonical=f"https://{hostname}",
    )


def _tracking(investigation_id: str, hostname: str) -> Investigation:
    return Investigation(
        id=investigation_id,
        target_url=_url(hostname),
        created_at=datetime.now(UTC),
        status=InvestigationStatus.RUNNING,
    )


@pytest.fixture
def store(tmp_path) -> SqliteStore:  # type: ignore[no-untyped-def]
    return SqliteStore(str(tmp_path / "phishscan.db"))


class TestInvestigationDurability:
    async def test_record_survives_a_new_repository_instance(self, tmp_path) -> None:  # type: ignore[no-untyped-def]
        """The restart case: a fresh repository over the same file still sees it."""
        db = str(tmp_path / "phishscan.db")
        await SqliteInvestigationRepository(SqliteStore(db)).create(_tracking("inv_a", LEGITIMATE_HOSTNAME))

        reopened = SqliteInvestigationRepository(SqliteStore(db))
        found = await reopened.get("inv_a")

        assert found is not None
        assert found.id == "inv_a"
        assert found.target_url.hostname == LEGITIMATE_HOSTNAME

    async def test_missing_id_returns_none(self, store: SqliteStore) -> None:
        assert await SqliteInvestigationRepository(store).get("inv_nope") is None

    async def test_list_is_most_recently_created_first(self, store: SqliteStore) -> None:
        repo = SqliteInvestigationRepository(store)
        for i in range(3):
            await repo.create(_tracking(f"inv_{i}", LEGITIMATE_HOSTNAME))

        assert [i.id for i in await repo.list()] == ["inv_2", "inv_1", "inv_0"]

    async def test_update_replaces_in_place_without_reordering(self, store: SqliteStore) -> None:
        repo = SqliteInvestigationRepository(store)
        first = _tracking("inv_0", LEGITIMATE_HOSTNAME)
        await repo.create(first)
        await repo.create(_tracking("inv_1", PHISHING_HOSTNAME))

        await repo.update(first.with_failure("boom", completed_at=datetime.now(UTC)))

        listed = await repo.list()
        assert [i.id for i in listed] == ["inv_1", "inv_0"], "an update must not re-sort history"
        updated = await repo.get("inv_0")
        assert updated is not None
        assert updated.status is InvestigationStatus.FAILED
        assert updated.error_message == "boom"

    async def test_a_completed_result_round_trips_intact(
        self, store: SqliteStore, investigation_service: InvestigationService
    ) -> None:
        """The whole `InvestigationResult` — graph, findings, evidence,
        diagnostics — has to come back byte-identical, since the durable
        schema *is* the domain schema."""
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        tracking = _tracking(result.id, PHISHING_HOSTNAME).with_result(result, completed_at=datetime.now(UTC))
        repo = SqliteInvestigationRepository(store)
        await repo.create(tracking)

        restored = await repo.get(result.id)

        assert restored is not None
        assert restored.result is not None
        assert restored.result == result


class TestConcurrentWritesGetAStableOrder:
    """`SqliteStore.put` assigns `seq` with a subquery inside the INSERT, so
    concurrent writers cannot be handed the same `seq` (which they were,
    when it was a separate `SELECT MAX(seq)` in autocommit before the write
    lock). A duplicate `seq` makes `list()`'s `ORDER BY seq DESC` fall back
    to b-tree order for the tied rows — history out of creation order.
    """

    async def test_many_concurrent_puts_get_distinct_sequential_seqs(self, store: SqliteStore) -> None:
        n = 200
        await asyncio.gather(
            *(
                store.put("c", f"id{i}", f'{{"i": {i}}}', timestamp="2026-01-01T00:00:00+00:00")
                for i in range(n)
            )
        )

        with sqlite3.connect(store._path) as connection:  # noqa: SLF001 - reading raw rows is the point
            seqs = [row[0] for row in connection.execute("SELECT seq FROM records WHERE collection = 'c'").fetchall()]

        assert len(seqs) == n
        assert sorted(seqs) == list(range(1, n + 1)), "every concurrent write must get its own seq, 1..n"

    async def test_list_order_is_a_total_order_and_stable_under_concurrent_creates(
        self, store: SqliteStore
    ) -> None:
        repo = SqliteInvestigationRepository(store)
        await asyncio.gather(*(repo.create(_tracking(f"inv_{i}", LEGITIMATE_HOSTNAME)) for i in range(50)))

        first = [i.id for i in await repo.list()]
        second = [i.id for i in await repo.list()]

        assert len(first) == 50
        assert len(set(first)) == 50, "no record dropped or duplicated"
        assert first == second, "list order must be a stable total order, not b-tree order over seq ties"

    async def test_sequential_creates_are_listed_newest_first(self, store: SqliteStore) -> None:
        repo = SqliteInvestigationRepository(store)
        for i in range(5):
            await repo.create(_tracking(f"inv_{i}", LEGITIMATE_HOSTNAME))
        assert [i.id for i in await repo.list()] == ["inv_4", "inv_3", "inv_2", "inv_1", "inv_0"]


class TestReportDurability:
    async def test_report_survives_a_new_repository_instance(
        self, tmp_path, investigation_service: InvestigationService
    ) -> None:  # type: ignore[no-untyped-def]
        db = str(tmp_path / "phishscan.db")
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        report = ReportBuilder().build(result)
        await SqliteReportRepository(SqliteStore(db)).create(report)

        restored = await SqliteReportRepository(SqliteStore(db)).get(report.metadata.report_id)

        assert restored is not None
        assert restored == report

    async def test_list_is_most_recently_generated_first(
        self, store: SqliteStore, investigation_service: InvestigationService
    ) -> None:
        repo = SqliteReportRepository(store)
        ids = []
        for hostname in (LEGITIMATE_HOSTNAME, PHISHING_HOSTNAME):
            result = await investigation_service.investigate(f"https://{hostname}/x")
            report = ReportBuilder().build(result)
            await repo.create(report)
            ids.append(report.metadata.report_id)

        assert [r.metadata.report_id for r in await repo.list()] == list(reversed(ids))
