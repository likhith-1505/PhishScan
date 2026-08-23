"""The DNS provider boundary.

`services.enrichment.EnrichmentService` depends on this interface only —
never on a concrete resolver library or DNS-over-HTTPS vendor. Swap
a simulated implementation for a real one (e.g. backed by `dnspython` or a hosted
resolver API) without touching any calling code.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from pydantic import BaseModel, ConfigDict, Field

from domain.infrastructure.models import DnsRecord
from providers.source import EnrichmentSource


class DnsLookupResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    hostname: str
    records: list[DnsRecord] = Field(default_factory=list)
    source: EnrichmentSource | None = None

    @property
    def ip_addresses(self) -> list[str]:
        return [r.value for r in self.records if r.type in ("A", "AAAA")]

    @property
    def nameservers(self) -> list[str]:
        return [r.value for r in self.records if r.type == "NS"]


class DnsProvider(ABC):
    @abstractmethod
    async def lookup(self, hostname: str) -> DnsLookupResult:
        """Resolve `hostname`'s DNS records (A/AAAA/NS/MX/TXT, as available)."""
        raise NotImplementedError
