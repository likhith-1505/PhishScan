"""Per-IP ASN coverage: one observation for every address DNS actually returned.

Enrichment used to perform exactly one ASN lookup, for `dns.ip_addresses[0]`.
A domain resolving into several networks therefore got one ASN observation and
its other IP nodes carried no `ANNOUNCED_BY` edge at all — cloudflare.com
resolves to four addresses and three of them had no network attribution.

That was missing evidence rather than wrong evidence, but it is still a hole:
"which networks host this domain" is a question about all of its addresses, and
a multi-homed or CDN-fronted domain is exactly the case where the answer is
interesting.

The model here is deliberately **per-IP and outcome-carrying** rather than a
list of ASNs. A bare `list[AsnResult]` would lose which address each answer was
about, and would have no way to represent an address whose lookup failed — the
two facts the graph and the diagnostics both need. Every observation names its
address, and an unsuccessful one is retained rather than dropped, so "we asked
and it timed out" stays distinguishable from "we never asked".

**Temporal scope.** Each observation describes routing as the provider sees it
*now*, at `result.source.retrieved_at`. There is no historical routing archive
behind this, so an observation is never evidence that an address was in a given
AS at some earlier time — see `services/graph/live_graph_provider.py`, which
states the same limitation for the enrichment path as a whole.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from providers.asn.interface import AsnResult


class AsnObservationStatus(StrEnum):
    """The outcome of one address's ASN lookup.

    Mirrors the provider's error codes rather than flattening them, because
    the difference is the whole point: an address the registry has no origin
    for is a fact about the address, an address we could not ask about is a
    fact about us, and an address nothing could announce is neither.
    """

    OK = "ok"
    """The provider returned an announcing ASN for this address."""

    NO_DATA = "no_data"
    """The provider answered and holds no origin for this address."""

    TIMEOUT = "timeout"
    """The lookup did not complete in time. Says nothing about the address."""

    PROVIDER_ERROR = "provider_error"
    """The lookup failed or returned something unparseable."""

    NOT_APPLICABLE = "not_applicable"
    """The address is not globally routable, so no ASN can announce it and no
    lookup was attempted."""


class AsnCoverageStatus(StrEnum):
    """A summary of the whole ASN stage, for diagnostics and UI copy only.

    Never a source of per-IP data: a `PARTIAL` stage does not license
    attributing one address's ASN to another, and an `ALL_FAILED` stage does
    not license claiming any address has no ASN. Read `observations` for
    anything that makes a claim about a specific address.
    """

    ALL_SUCCESS = "all_success"
    PARTIAL = "partial"
    ALL_FAILED = "all_failed"
    NO_APPLICABLE_IPS = "no_applicable_ips"
    """Either DNS returned no addresses, or none of them could have an ASN."""


_ERROR_CODE_STATUS = {
    "asn_no_data": AsnObservationStatus.NO_DATA,
    "asn_timeout": AsnObservationStatus.TIMEOUT,
    "asn_not_applicable": AsnObservationStatus.NOT_APPLICABLE,
}


def observation_status_for_error(error_code: str | None) -> AsnObservationStatus:
    """Map a provider error code onto an observation status.

    Anything unrecognised is `PROVIDER_ERROR` — the conservative reading, since
    an unmapped failure is certainly not evidence about the address.
    """
    return _ERROR_CODE_STATUS.get(error_code or "", AsnObservationStatus.PROVIDER_ERROR)


class AsnObservation(BaseModel):
    """One address's ASN lookup outcome, successful or not."""

    model_config = ConfigDict(frozen=True)

    ip_address: str
    """The address this observation is about, canonical. Always populated —
    an observation with no address would be exactly the flat-list-of-ASNs
    shape this model exists to avoid."""

    status: AsnObservationStatus
    result: AsnResult | None = None
    """The provider's answer. Present if and only if `status is OK`; the
    validator below enforces that so an unsuccessful observation can never
    carry a result someone later reads as one."""

    error_code: str | None = None
    duration_ms: float = 0.0

    def model_post_init(self, _: object, /) -> None:
        if (self.status is AsnObservationStatus.OK) != (self.result is not None):
            raise ValueError(
                f"AsnObservation for {self.ip_address}: status {self.status} and "
                f"result={'set' if self.result else 'None'} disagree"
            )


class AsnCoverage(BaseModel):
    """Every ASN observation for one investigation, in DNS answer order.

    Ordering is by the address order DNS returned, not by which lookup
    finished first — the lookups run concurrently, so completion order varies
    between runs and would otherwise make the graph and the API output differ
    from one investigation to the next for identical evidence.
    """

    model_config = ConfigDict(frozen=True)

    observations: list[AsnObservation] = Field(default_factory=list)

    @classmethod
    def of(cls, *results: AsnResult) -> AsnCoverage:
        """Coverage built from successful observations, in the given order.

        The address of each observation is the one its own result names, so the
        IP-to-observation link can never be lost or transposed.
        """
        return cls(
            observations=[
                AsnObservation(ip_address=r.ip_address, status=AsnObservationStatus.OK, result=r)
                for r in results
            ]
        )

    @property
    def successful(self) -> list[AsnObservation]:
        return [o for o in self.observations if o.status is AsnObservationStatus.OK]

    @property
    def results(self) -> list[AsnResult]:
        return [o.result for o in self.observations if o.result is not None]

    @property
    def status(self) -> AsnCoverageStatus:
        applicable = [o for o in self.observations if o.status is not AsnObservationStatus.NOT_APPLICABLE]
        if not applicable:
            return AsnCoverageStatus.NO_APPLICABLE_IPS
        succeeded = sum(1 for o in applicable if o.status is AsnObservationStatus.OK)
        if succeeded == 0:
            return AsnCoverageStatus.ALL_FAILED
        if succeeded == len(applicable):
            return AsnCoverageStatus.ALL_SUCCESS
        return AsnCoverageStatus.PARTIAL

    @property
    def distinct_asns(self) -> list[str]:
        """Every distinct announcing ASN observed, in first-seen order.

        More than one means the domain's addresses are announced by more than
        one network, and no single ASN can honestly be called "the" hosting
        network for it.
        """
        seen: list[str] = []
        for observation in self.successful:
            assert observation.result is not None
            if observation.result.asn not in seen:
                seen.append(observation.result.asn)
        return seen

    def for_address(self, ip_address: str) -> AsnObservation | None:
        return next((o for o in self.observations if o.ip_address == ip_address), None)

    @property
    def primary(self) -> AsnResult | None:
        """The observation for the *first* address DNS returned, if it succeeded.

        Deliberately anchored to that specific address rather than "the first
        lookup that happened to succeed". `InvestigationSummary` presents
        `ip_address`, `asn`, `country` and `hosting_provider` together as one
        block describing the target's primary address; picking the ASN from a
        different address than the one shown beside it would make that block
        internally inconsistent while looking perfectly reasonable.

        `None` when the first address has no successful observation — even if
        a later address does. The other observations are not lost; they are in
        `observations`, and the graph carries every one of them.
        """
        if not self.observations:
            return None
        return self.observations[0].result
