"""The ASN / network-ownership provider boundary."""

from __future__ import annotations

from abc import ABC, abstractmethod

from pydantic import BaseModel, ConfigDict


class AsnResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    ip_address: str
    asn: str
    organization: str
    country: str | None = None


class AsnProvider(ABC):
    @abstractmethod
    async def lookup(self, ip_address: str) -> AsnResult:
        """Look up the announcing ASN and organization for `ip_address`."""
        raise NotImplementedError
