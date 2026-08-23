"""The certificate transparency provider boundary.

Two implementations sit behind this: `crt_sh.py` and `cert_spotter.py`, with
`failover.py` composing them. Nothing above this module knows or cares which
log-search service answered — the canonical result records it in `providers`
rather than changing shape.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from domain.infrastructure.models import CertificateInfo
from providers.source import EnrichmentSource


class CertificateTransparencyStatus(StrEnum):
    """The outcome of the whole CT lookup, across every provider tried.

    `NO_DATA` and `UNAVAILABLE` are deliberately distinct and must never be
    collapsed: "the logs hold no certificate for this domain" is a finding
    about the domain, and "we could not reach the logs" is a finding about us.
    """

    AVAILABLE = "available"
    NO_DATA = "no_data"
    UNAVAILABLE = "unavailable"


class CertificateTransparencyAttempt(BaseModel):
    """One provider's attempt within a CT lookup — see `failover.py`."""

    model_config = ConfigDict(frozen=True)

    provider: str
    status: CertificateTransparencyStatus
    duration_ms: float
    record_count: int | None = None
    error_code: str | None = None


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
    """When this certificate was logged/observed, distinct from `source.retrieved_at` (when *we* looked it up).

    `None` when the answering provider does not report one. crt.sh exposes an
    `entry_timestamp`; Cert Spotter's issuances endpoint does not, and no value
    is invented to fill the gap.
    """

    fingerprint_sha256: str | None = None
    """Lowercase hex SHA-256 of the DER certificate, when the provider reports
    one. This is a certificate's exact identity, so it is the preferred key for
    recognising that two providers returned the same certificate. Cert Spotter
    reports it as `cert_sha256`; crt.sh does not report one at all."""

    providers: list[str] = Field(default_factory=list)
    """Every provider that observed this certificate, in the order tried. Both
    log-search services index overlapping but different sets of CT logs, so
    "crt.sh and Cert Spotter both saw this" is a stronger observation than
    either alone — and discarding one of them would throw that away."""

    status: CertificateTransparencyStatus = CertificateTransparencyStatus.AVAILABLE
    attempts: list[CertificateTransparencyAttempt] = Field(default_factory=list)
    """What each provider actually did. Surfaced in investigation diagnostics so
    a certificate-less result can explain itself."""

    source: EnrichmentSource | None = None


class CertificateTransparencyProvider(ABC):
    @abstractmethod
    async def lookup(self, hostname: str) -> CertificateTransparencyResult:
        """Look up the current TLS certificate for `hostname` and any domains observed sharing it."""
        raise NotImplementedError
