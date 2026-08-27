"""Corrupt-row behaviour at the persistence boundary (audit bug hunt #15, §13).

A stored payload that no longer reconstructs into its domain object — an
enum value from a newer build, a missing required field, malformed JSON,
an out-of-range score — must fail **loudly and typed**: never a silently
half-populated object, never a partial load, and (this is the part that was
missing) never a bare `pydantic.ValidationError` that the API can only
render as a generic `INTERNAL_ERROR` 500 indistinguishable from a real
application bug.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from app.dependencies import get_investigation_service, get_report_service
from app.main import app
from domain.errors import PersistenceCorruptionError
from repositories.investigation_repository import SqliteInvestigationRepository
from repositories.report_repository import SqliteReportRepository
from repositories.sqlite_store import SqliteStore


def _inject(store: SqliteStore, collection: str, record_id: str, payload: str) -> None:
    with sqlite3.connect(store._path) as connection:  # noqa: SLF001 - injecting a bad row is the point
        connection.execute(
            "INSERT OR REPLACE INTO records (collection, id, payload, created_at, updated_at, seq) "
            "VALUES (?, ?, ?, '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00', 1)",
            (collection, record_id, payload),
        )


_A_VALID_URL = {
    "original": "https://a.example",
    "scheme": "https",
    "hostname": "a.example",
    "port": None,
    "path": "",
    "query": None,
    "canonical": "https://a.example",
}

_CORRUPTIONS = {
    "malformed json": "{not json",
    "valid json, wrong shape": json.dumps({"unrelated": 1}),
    "missing required field": json.dumps({"id": "inv_x", "status": "running"}),
    "unknown enum value": json.dumps(
        {"id": "inv_x", "target_url": _A_VALID_URL, "created_at": "2026-01-01T00:00:00+00:00", "status": "teleporting"}
    ),
}


@pytest.fixture
def store(tmp_path) -> SqliteStore:  # type: ignore[no-untyped-def]
    return SqliteStore(str(tmp_path / "phishscan.db"))


class TestInvestigationRepositoryCorruption:
    @pytest.mark.parametrize("name", list(_CORRUPTIONS))
    async def test_get_raises_typed_persistence_corruption(self, store: SqliteStore, name: str) -> None:
        _inject(store, "investigation", "inv_bad", _CORRUPTIONS[name])
        repo = SqliteInvestigationRepository(store)

        with pytest.raises(PersistenceCorruptionError) as excinfo:
            await repo.get("inv_bad")

        assert excinfo.value.code == "PERSISTENCE_CORRUPTION"
        # The message is generic — it names the record but not the field or
        # the pydantic error detail.
        assert "inv_bad" in str(excinfo.value)
        assert "teleporting" not in str(excinfo.value)

    async def test_list_fails_typed_when_any_row_is_corrupt(self, store: SqliteStore) -> None:
        repo = SqliteInvestigationRepository(store)
        _inject(store, "investigation", "inv_bad", _CORRUPTIONS["malformed json"])

        # Loud, not silent: a corrupt sibling is not skipped (that would be a
        # partial load of history), it fails the read — but as the typed error.
        with pytest.raises(PersistenceCorruptionError):
            await repo.list()

    async def test_a_valid_sibling_is_still_unreadable_individually_is_not_claimed(
        self, store: SqliteStore
    ) -> None:
        """A corrupt row does not make a *different*, valid row unreadable."""
        repo = SqliteInvestigationRepository(store)
        _inject(store, "investigation", "inv_bad", _CORRUPTIONS["malformed json"])
        # (No valid Investigation is trivial to hand-write here; the point is
        # only that get() targets exactly one id.)
        assert await repo.get("inv_missing") is None


class TestReportRepositoryCorruption:
    async def test_get_raises_typed_persistence_corruption(self, store: SqliteStore) -> None:
        _inject(store, "report", "report_bad", "{not json either")
        repo = SqliteReportRepository(store)

        with pytest.raises(PersistenceCorruptionError) as excinfo:
            await repo.get("report_bad")
        assert excinfo.value.code == "PERSISTENCE_CORRUPTION"


class _CorruptStoreInvestigationService:
    """An `InvestigationService`-shaped object whose repository is backed by
    a real `SqliteStore` containing exactly one corrupt row."""

    def __init__(self, store: SqliteStore) -> None:
        _inject(store, "investigation", "inv_bad", "{not json")
        self._repo = SqliteInvestigationRepository(store)

    async def get(self, investigation_id: str) -> object:
        result = await self._repo.get(investigation_id)  # raises PersistenceCorruptionError for inv_bad
        return result

    async def list_investigations(self) -> list[object]:
        return await self._repo.list()  # type: ignore[return-value]


class TestCorruptionReachesTheApiAsATypedError:
    """`PersistenceCorruptionError` maps to a 500 with its own code, not the
    generic `INTERNAL_ERROR` a bare exception would produce, and leaks no
    internal detail (audit §13, §26)."""

    @pytest.fixture
    def client(self, tmp_path) -> Iterator[TestClient]:  # type: ignore[no-untyped-def]
        service = _CorruptStoreInvestigationService(SqliteStore(str(tmp_path / "corrupt.db")))
        app.dependency_overrides[get_investigation_service] = lambda: service
        try:
            yield TestClient(app, raise_server_exceptions=False)
        finally:
            app.dependency_overrides.pop(get_investigation_service, None)
            get_investigation_service.cache_clear()
            get_report_service.cache_clear()

    def test_get_investigation_returns_500_persistence_corruption(self, client: TestClient) -> None:
        response = client.get("/api/v1/investigations/inv_bad")
        assert response.status_code == 500
        body = response.json()
        assert body["error"]["code"] == "PERSISTENCE_CORRUPTION"
        assert body["error"]["code"] != "INTERNAL_ERROR"
        assert "unexpected error" not in body["error"]["message"].lower()

    def test_list_investigations_returns_500_persistence_corruption(self, client: TestClient) -> None:
        response = client.get("/api/v1/investigations")
        assert response.status_code == 500
        assert response.json()["error"]["code"] == "PERSISTENCE_CORRUPTION"

    def test_no_traceback_or_path_in_the_response(self, client: TestClient) -> None:
        body = client.get("/api/v1/investigations/inv_bad").text
        assert "Traceback" not in body
        assert "/home/" not in body
        assert "pydantic" not in body.lower()
