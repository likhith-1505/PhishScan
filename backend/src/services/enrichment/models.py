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
from services.enrichment.asn_coverage import AsnCoverage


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
    asn_coverage: AsnCoverage = Field(default_factory=AsnCoverage)
    """One ASN observation per address DNS returned — see
    `services/enrichment/asn_coverage.py`.

    Replaces a single `asn: AsnResult | None` populated from one lookup of
    `dns.ip_addresses[0]`, which left every other resolved address with no
    network attribution at all."""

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
    def asn(self) -> AsnResult | None:
        """The ASN observation for the target's *primary* address.

        Kept as a property, with a stated meaning, rather than removed: several
        consumers legitimately want one network to show beside the one IP
        address `InvestigationSummary` displays, and that block has to be
        internally consistent. It is the observation for `dns.ip_addresses[0]`
        specifically — never "whichever lookup happened to succeed first",
        which would let the summary show an ASN belonging to a different
        address than the one printed next to it.

        Anything making a claim about the domain's hosting *as a whole* must
        read `asn_coverage` instead. `asn_coverage.distinct_asns` having more
        than one entry means no single ASN can honestly be called the hosting
        network for this domain.
        """
        return self.asn_coverage.primary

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
        results: list[object] = [self.dns, self.rdap, self.certificate_transparency, self.live_tls]
        # Every ASN observation counts, not just the primary one: a simulated
        # provider answering for the second address makes this evidence
        # simulated just as surely as one answering for the first.
        results.extend(self.asn_coverage.results)
        providers = [
            source.provider
            for result in results
            if result is not None and (source := getattr(result, "source", None)) is not None
        ]
        if not providers:
            return EnrichmentProvenance.UNKNOWN
        if any(is_simulated_provider(provider) for provider in providers):
            return EnrichmentProvenance.SIMULATED
        return EnrichmentProvenance.OBSERVED
