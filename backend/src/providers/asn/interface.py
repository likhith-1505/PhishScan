"""The ASN / network-ownership provider boundary."""

from __future__ import annotations

from abc import ABC, abstractmethod

from pydantic import BaseModel, ConfigDict

from providers.source import EnrichmentSource


class AsnResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    ip_address: str
    asn: str
    organization: str
    country: str | None = None
    prefix: str | None = None
    """The announced CIDR prefix `ip_address` falls within, if the provider reports one."""
    source: EnrichmentSource | None = None


class AsnProvider(ABC):
    @abstractmethod
    async def lookup(self, ip_address: str) -> AsnResult:
        """Look up the announcing ASN and organization for `ip_address`."""
        raise NotImplementedError
