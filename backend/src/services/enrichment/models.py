"""The aggregated output of a single enrichment pass."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from domain.investigation.diagnostics import ProviderDiagnostic
from domain.investigation.enums import EnrichmentProvenance
from providers.asn.interface import AsnResult
from providers.ct.interface import CertificateTransparencyResult
from providers.dns.interface import DnsLookupResult
from providers.rdap.interface import RdapResult
from providers.source import is_simulated_provider
from providers.tls.interface import TlsInspectionResult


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
    live_tls: TlsInspectionResult | None = None
    """The certificate the target is serving right now, from an actual TLS
    handshake — categorically different evidence from `certificate_transparency`
    above, which is a log of what was issued in the past. `None` means the
    handshake did not happen or yielded nothing; it never means "use the CT
    entry instead". See `providers/tls/live.py`."""
    # Real, measured per-provider timing/status — see `_safe_call` in
    # `services/enrichment/service.py`. Not derived from the four fields
    # above (a provider can succeed with an empty-but-valid result), so
    # this is the only reliable source of "did DNS actually work".
    diagnostics: list[ProviderDiagnostic] = Field(default_factory=list)

    @property
    def provenance(self) -> EnrichmentProvenance:
        """Whether the infrastructure evidence here was really observed.

        Derived from the identity of the providers that actually returned
        data (`EnrichmentSource.provider`), never from configuration — so it
        reports what genuinely happened rather than what the process was
        configured to do, and cannot drift from it.

        `UNKNOWN` when nothing returned at all: with no provider result
        there is no evidence to characterize, and claiming either answer
        would be an assertion the data does not support.
        """
        providers = [
            result.source.provider
            for result in (self.dns, self.rdap, self.certificate_transparency, self.asn, self.live_tls)
            if result is not None and result.source is not None
        ]
        if not providers:
            return EnrichmentProvenance.UNKNOWN
        if any(is_simulated_provider(provider) for provider in providers):
            return EnrichmentProvenance.SIMULATED
        return EnrichmentProvenance.OBSERVED
