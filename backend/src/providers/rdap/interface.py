"""The RDAP (registration data) provider boundary."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from providers.source import EnrichmentSource


class RdapRegistrationStatus(StrEnum):
    """What the registry actually said about this domain.

    `NOT_REGISTERED` is a definitive answer *about the domain*, not a provider
    failure — the registry was reached and authoritatively reported no such
    object. It used to be raised as an error, so an unregistered domain and an
    unreachable registry were both recorded as "RDAP failed".
    """

    REGISTERED = "registered"
    NOT_REGISTERED = "not_registered"


class RdapResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    hostname: str
    registration_status: RdapRegistrationStatus = RdapRegistrationStatus.REGISTERED
    registrar: str | None
    registered_on: datetime | None
    domain_age_days: int | None
    # Additive fields beyond the original mock shape — every one of these
    # is genuinely absent from some real RDAP responses (registrant data is
    # very often redacted for privacy), so all are optional.
    expires_on: datetime | None = None
    updated_on: datetime | None = None
    nameservers: list[str] = Field(default_factory=list)
    status: list[str] = Field(default_factory=list)
    registrant_organization: str | None = None
    registrar_id: str | None = None
    """The registrar's IANA Registrar ID where RDAP reports one — the stable
    identity `GraphBuilder` prefers over the registrar name (see
    `domain.infrastructure.canonicalize.canonical_registrar_identity`)."""
    source: EnrichmentSource | None = None

    @property
    def is_recently_registered(self) -> bool:
        return self.domain_age_days is not None and self.domain_age_days < 30


class RdapProvider(ABC):
    @abstractmethod
    async def lookup(self, hostname: str) -> RdapResult:
        """Look up registration data (registrar, creation date, ...) for `hostname`."""
        raise NotImplementedError
