"""The certificate transparency (crt.sh-style) provider boundary."""

from __future__ import annotations

from abc import ABC, abstractmethod

from pydantic import BaseModel, ConfigDict, Field

from domain.infrastructure.models import CertificateInfo


class CertificateTransparencyResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    hostname: str
    certificate: CertificateInfo | None
    # Other hostnames observed sharing this certificate or a SAN entry with it.
    related_domains: list[str] = Field(default_factory=list)


class CertificateTransparencyProvider(ABC):
    @abstractmethod
    async def lookup(self, hostname: str) -> CertificateTransparencyResult:
        """Look up the current TLS certificate for `hostname` and any domains observed sharing it."""
        raise NotImplementedError
