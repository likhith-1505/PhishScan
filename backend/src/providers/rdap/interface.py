"""The RDAP (registration data) provider boundary."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class RdapResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    hostname: str
    registrar: str | None
    registered_on: datetime | None
    domain_age_days: int | None

    @property
    def is_recently_registered(self) -> bool:
        return self.domain_age_days is not None and self.domain_age_days < 30


class RdapProvider(ABC):
    @abstractmethod
    async def lookup(self, hostname: str) -> RdapResult:
        """Look up registration data (registrar, creation date, ...) for `hostname`."""
        raise NotImplementedError
