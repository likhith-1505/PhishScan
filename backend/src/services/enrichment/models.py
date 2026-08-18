"""The aggregated output of a single enrichment pass."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from domain.investigation.diagnostics import ProviderDiagnostic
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
    # Real, measured per-provider timing/status — see `_safe_call` in
    # `services/enrichment/service.py`. Not derived from the four fields
    # above (a provider can succeed with an empty-but-valid result), so
    # this is the only reliable source of "did DNS actually work".
    diagnostics: list[ProviderDiagnostic] = Field(default_factory=list)
