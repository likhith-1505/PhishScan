"""The investigation persistence boundary.

`InvestigationService` depends on this interface only. Swapping
`InMemoryInvestigationRepository` for a database-backed one later should
not require any change above this layer.
"""

from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod

from domain.investigation.models import Investigation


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


class InMemoryInvestigationRepository(InvestigationRepository):
    """A process-local dict. Fine for this milestone; gone the moment the process restarts.

    Intentionally the *only* implementation for now — see the module
    docstring for why a real one can be added later without touching
    `InvestigationService`.
    """

    def __init__(self) -> None:
        self._store: dict[str, Investigation] = {}
        self._lock = asyncio.Lock()

    async def create(self, investigation: Investigation) -> Investigation:
        async with self._lock:
            self._store[investigation.id] = investigation
        return investigation

    async def get(self, investigation_id: str) -> Investigation | None:
        return self._store.get(investigation_id)

    async def update(self, investigation: Investigation) -> Investigation:
        async with self._lock:
            self._store[investigation.id] = investigation
        return investigation
