"""The certificate transparency (crt.sh-style) provider boundary."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from domain.infrastructure.models import CertificateInfo
from providers.source import EnrichmentSource


class CertificateTransparencyResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    hostname: str
    certificate: CertificateInfo | None
    # Other hostnames observed sharing this certificate or a SAN entry with it.
    related_domains: list[str] = Field(default_factory=list)
    # Every SAN entry observed across the certificates considered for this
    # lookup (deduplicated, lowercased) — a superset of `related_domains`,
    # which excludes the hostname itself. Kept distinct from `related_domains`
    # so future graph/finding work can reason about "what did this
    # certificate cover" separately from "what other domains does that imply".
    san_names: list[str] = Field(default_factory=list)
    certificate_id: str | None = None
    """The issuing CT log's certificate identifier (e.g. crt.sh's `id`), if the provider has one."""
    observed_at: datetime | None = None
    """When this certificate was logged/observed, distinct from `source.retrieved_at` (when *we* looked it up)."""
    source: EnrichmentSource | None = None


class CertificateTransparencyProvider(ABC):
    @abstractmethod
    async def lookup(self, hostname: str) -> CertificateTransparencyResult:
        """Look up the current TLS certificate for `hostname` and any domains observed sharing it."""
        raise NotImplementedError
