"""The live-TLS provider boundary.

Distinct from the certificate-transparency boundary next door, and the
distinction is the whole point. A CT log answers "was a certificate for this
name ever issued"; this answers "what certificate is this host serving right
now". They routinely disagree — a domain can rotate CAs, and the most recent
CT entry can be a certificate that was replaced months ago — so a system that
treats one as the other will confidently report the wrong issuer. That is
exactly the defect this interface exists to make unrepresentable.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from pydantic import BaseModel, ConfigDict, Field

from domain.infrastructure.models import CertificateInfo
from providers.source import EnrichmentSource


class TlsInspectionResult(BaseModel):
    """What the target's TLS endpoint actually presented.

    `certificate is None` means the handshake did not yield one — the host
    does not serve TLS, refused the connection, or was not reachable. It is
    never a cue to substitute a certificate from somewhere else.
    """

    model_config = ConfigDict(frozen=True)

    hostname: str
    certificate: CertificateInfo | None
    san_names: list[str] = Field(default_factory=list)
    """SANs read off the presented leaf certificate itself."""

    fingerprint_sha256: str | None = None
    """Lowercase hex SHA-256 of the DER-encoded leaf — the one identifier
    that pins *which* certificate this is, independent of issuer naming."""

    negotiated_protocol: str | None = None
    """e.g. "TLSv1.3". The protocol actually negotiated, not one we support."""

    peer_address: str | None = None
    """The IP the handshake was performed against — recorded so the
    certificate is attributable to a specific endpoint rather than to a
    hostname that may resolve to many."""

    source: EnrichmentSource | None = None


class TlsCertificateProvider(ABC):
    @abstractmethod
    async def inspect(self, hostname: str, ip_addresses: list[str]) -> TlsInspectionResult:
        """Observe the certificate `hostname` currently serves.

        `ip_addresses` are the addresses DNS already resolved for this
        investigation. Implementations connect to one of *these* — they must
        not re-resolve the hostname themselves, which would both duplicate
        work and reopen the rebinding gap `providers/net_guard.py` closes.
        """
        raise NotImplementedError
