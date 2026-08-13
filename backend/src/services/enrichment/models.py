"""The aggregated output of a single enrichment pass."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict

from providers.asn.interface import AsnResult
from providers.ct.interface import CertificateTransparencyResult
from providers.dns.interface import DnsLookupResult
from providers.rdap.interface import RdapResult


class EnrichmentResult(BaseModel):
    """Everything gathered about a hostname before graph construction and detection.

    Any of the provider results can legitimately be absent (a real DNS
    lookup can fail, a domain can have no certificate at all) — callers
    must handle `None` rather than assume full coverage.
    """

    model_config = ConfigDict(frozen=True)

    hostname: str
    dns: DnsLookupResult | None
    rdap: RdapResult | None
    certificate_transparency: CertificateTransparencyResult | None
    asn: AsnResult | None
