"""Where a single piece of graph evidence came from, and whether it was real.

The bug this exists to make structurally impossible: `GraphBuilder` used to
label every node it built with a hardcoded *category* string ("dns", "rdap",
"certificate_transparency", "asn") chosen by which branch of the builder ran
— never by which provider actually produced the data. A fabricated IP from
a simulated provider and a resolved one from `RealDnsProvider` therefore
serialized identically, and fabricated infrastructure was indistinguishable
from observed infrastructure all the way to the UI.

The providers already knew the difference (`EnrichmentSource.provider` is
`"mock_dns"` vs `"dns_resolver"`); the graph layer simply discarded it. So
provenance here is *always* derived from a provider identity via
`from_source`, never passed in by the caller as a literal. A builder branch
cannot describe a node's origin incorrectly, because it does not get to
describe it at all — it hands over the `EnrichmentSource` it used, and this
module answers.

`source` (the evidence category) and `provider` (who supplied it) are kept
separate on purpose: the category is what an analyst reasons about ("this
came from DNS"), the provider is what makes the claim auditable ("...via
dns_resolver, at 14:02:11Z").
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict

from providers.source import EnrichmentSource, is_simulated_provider


class EvidenceSource(StrEnum):
    """The kind of evidence, independent of which vendor supplied it."""

    TARGET = "target"
    """The analyst's own submitted URL — not evidence *from* anywhere."""

    DNS = "dns"
    RDAP = "rdap"
    LIVE_TLS = "live_tls"
    """A certificate observed on the target's own TLS endpoint, right now."""

    CERTIFICATE_TRANSPARENCY = "certificate_transparency"
    """A certificate a public CT log recorded at some point in the past."""

    ASN = "asn"
    DERIVED = "derived-from-observation"
    """Computed by comparing separately-observed facts; no single provider
    reports it (see `STRUCTURALLY_IDENTICAL_TO` in `services/graph/builder.py`).

    The wire value is the longer `"derived-from-observation"` rather than a
    tidier `"derived"` because `Evidence.source` on findings has used exactly
    that string since well before this enum existed. One vocabulary shared by
    both is worth more than a shorter one that differs by field."""


class EvidenceStatus(StrEnum):
    OBSERVED = "observed"
    """A real provider genuinely saw this, and it describes the present."""

    HISTORICAL = "historical"
    """Really observed, but by a log describing the past — a CT entry is a
    record that a certificate *was* issued, never proof it is being served
    now. Distinct from OBSERVED so the graph can carry both without one
    silently standing in for the other."""

    SIMULATED = "simulated"
    """Fabricated by a mock provider. Never a real-world fact."""

    DERIVED = "derived"
    """Computed from other evidence rather than reported by a provider."""

    UNAVAILABLE = "unavailable"
    """A provider was consulted and could not supply this. Recorded rather
    than dropped, so "we looked and found nothing" stays distinguishable
    from "we never looked"."""


class EvidenceProvenance(BaseModel):
    """Attached to every graph node and edge. Never optional, never guessed."""

    model_config = ConfigDict(frozen=True)

    source: EvidenceSource
    status: EvidenceStatus
    provider: str | None = None
    """The provider identity that supplied this (`EnrichmentSource.provider`)
    — `"dns_resolver"`, `"mock_ct"`, `"live_tls"`. `None` only where no
    provider was involved at all: the submitted target, and derived facts."""

    observed_at: datetime | None = None
    """When the supplying provider retrieved it. `None` where unknown; never
    backfilled with the graph-build instant, which would assert an
    observation that did not happen."""

    @classmethod
    def from_source(
        cls,
        source: EvidenceSource,
        enrichment_source: EnrichmentSource | None,
        *,
        historical_at: datetime | None = None,
    ) -> EvidenceProvenance:
        """Derive provenance from the provider that actually produced the data.

        `historical_at`, when given, marks this as evidence about the past
        (a CT log's own `observed_at`) rather than the present, and is used
        as `observed_at` in preference to the retrieval time.

        A `None` `enrichment_source` means the provider returned data without
        identifying itself — that is not a licence to assume it was real, so
        the status is UNAVAILABLE and the claim stays unmade.
        """
        if enrichment_source is None:
            return cls(source=source, status=EvidenceStatus.UNAVAILABLE, provider=None, observed_at=historical_at)
        if is_simulated_provider(enrichment_source.provider):
            status = EvidenceStatus.SIMULATED
        elif historical_at is not None or source is EvidenceSource.CERTIFICATE_TRANSPARENCY:
            status = EvidenceStatus.HISTORICAL
        else:
            status = EvidenceStatus.OBSERVED
        return cls(
            source=source,
            status=status,
            provider=enrichment_source.provider,
            observed_at=historical_at or enrichment_source.retrieved_at,
        )

    @classmethod
    def target(cls, observed_at: datetime | None) -> EvidenceProvenance:
        """The submitted URL itself: known exactly, from no provider."""
        return cls(source=EvidenceSource.TARGET, status=EvidenceStatus.OBSERVED, provider=None, observed_at=observed_at)

    @classmethod
    def derived(cls, observed_at: datetime | None) -> EvidenceProvenance:
        return cls(source=EvidenceSource.DERIVED, status=EvidenceStatus.DERIVED, provider=None, observed_at=observed_at)

    @classmethod
    def legacy(cls, evidence_source: str) -> EvidenceProvenance:
        """Reconstruct provenance for a record persisted before this field existed.

        Those records stored only the evidence *category* — the very thing
        that could not distinguish a resolved address from a fabricated one —
        so the honest status is UNAVAILABLE. Upgrading them to OBSERVED would
        assert exactly the claim the stored data cannot support, and would
        quietly relabel the fabricated infrastructure already sitting in
        people's databases as real. See `InfrastructureNode`'s validator.
        """
        try:
            source = EvidenceSource(evidence_source)
        except ValueError:
            source = EvidenceSource.DERIVED if "derived" in evidence_source else EvidenceSource.DNS
        return cls(source=source, status=EvidenceStatus.UNAVAILABLE, provider=None, observed_at=None)

    @property
    def is_fabricated(self) -> bool:
        return self.status is EvidenceStatus.SIMULATED
