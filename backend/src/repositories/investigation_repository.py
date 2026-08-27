"""The investigation persistence boundary.

`InvestigationService` depends on this interface only, so which
implementation is active is purely a wiring decision in
`app/dependencies.py` (driven by `PHISHSCAN_PERSISTENCE`).

Two implementations:
  - `InMemoryInvestigationRepository` — process-local, used by the test
    suite and by anyone who explicitly wants a stateless service.
  - `SqliteInvestigationRepository` — durable across restarts, the default.
"""

from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod

from pydantic import ValidationError

from domain.errors import PersistenceCorruptionError
from domain.investigation.models import Investigation
from repositories.sqlite_store import SqliteStore
from utils.clock import Clock, SystemClock


def _deserialize(payload: str, record_id: str | None) -> Investigation:
    """`Investigation.model_validate_json`, but a rejection becomes a typed
    `PersistenceCorruptionError` instead of a bare `pydantic` `ValidationError`
    that the API can only render as a generic 500 — see that error's docstring.
    """
    try:
        return Investigation.model_validate_json(payload)
    except ValidationError as exc:
        which = f" '{record_id}'" if record_id else ""
        raise PersistenceCorruptionError(
            f"A stored investigation record{which} could not be read — the persisted data does not "
            "match this build's investigation schema."
        ) from exc


class InvestigationRepository(ABC):
    @abstractmethod
    async def create(self, investigation: Investigation) -> Investigation:
        raise NotImplementedError

    @abstractmethod
    async def get(self, investigation_id: str) -> Investigation | None:
        raise NotImplementedError

    @abstractmethod
    async def update(self, investigation: Investigation) -> Investigation:
        raise NotImplementedError

    @abstractmethod
    async def list(self) -> list[Investigation]:
        raise NotImplementedError


class InMemoryInvestigationRepository(InvestigationRepository):
    """A process-local dict. Fine for this milestone; gone the moment the process restarts.

    Intentionally the *only* implementation for now — see the module
    docstring for why a real one can be added later without touching
    `InvestigationService`.
    """

    def __init__(self) -> None:
        self._store: dict[str, Investigation] = {}
        self._order: list[str] = []
        self._lock = asyncio.Lock()

    async def create(self, investigation: Investigation) -> Investigation:
        async with self._lock:
            if investigation.id not in self._store:
                self._order.append(investigation.id)
            self._store[investigation.id] = investigation
        return investigation

    async def get(self, investigation_id: str) -> Investigation | None:
        return self._store.get(investigation_id)

    async def update(self, investigation: Investigation) -> Investigation:
        async with self._lock:
            # `investigation.id` is always already in `_order` by the time
            # `update` is called (the RUNNING tracking record was `create`d
            # first) — this branch only guards against a hypothetical future
            # caller that updates without creating.
            if investigation.id not in self._store:
                self._order.append(investigation.id)
            self._store[investigation.id] = investigation
        return investigation

    async def list(self) -> list[Investigation]:
        # Most recently created first — what a history view should show.
        return [self._store[investigation_id] for investigation_id in reversed(self._order)]


class SqliteInvestigationRepository(InvestigationRepository):
    """Durable investigation storage.

    The record stored is the `Investigation` tracking model's own JSON, so
    the durable schema is exactly the validated domain schema — there is no
    second, hand-maintained table definition to drift from it. Reading
    back goes through `model_validate_json`, which means a payload written
    by an older build that no longer satisfies the model fails loudly here
    (as `PersistenceCorruptionError`, never a half-populated object) rather
    than silently producing garbage.
    """

    _COLLECTION = "investigation"

    def __init__(self, store: SqliteStore, clock: Clock | None = None) -> None:
        self._store = store
        self._clock = clock or SystemClock()

    async def create(self, investigation: Investigation) -> Investigation:
        await self._write(investigation)
        return investigation

    async def get(self, investigation_id: str) -> Investigation | None:
        payload = await self._store.get(self._COLLECTION, investigation_id)
        return None if payload is None else _deserialize(payload, investigation_id)

    async def update(self, investigation: Investigation) -> Investigation:
        await self._write(investigation)
        return investigation

    async def list(self) -> list[Investigation]:
        payloads = await self._store.list(self._COLLECTION)
        return [_deserialize(payload, None) for payload in payloads]

    async def _write(self, investigation: Investigation) -> None:
        await self._store.put(
            self._COLLECTION,
            investigation.id,
            investigation.model_dump_json(),
            timestamp=self._clock.now().isoformat(),
        )
