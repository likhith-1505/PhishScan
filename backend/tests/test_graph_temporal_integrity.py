"""Temporal integrity of the constructed graph, and the structural invariants
every graph must satisfy regardless of what providers returned.

The defect these exist around: `GraphBuilder` guards the certificate-
transparency observation instant before using it as `first_seen`/`last_seen`
(a CT log's `entry_timestamp` is external data, and a value at or after our
own retrieval time is temporally impossible), but it used to derive
`EvidenceProvenance.observed_at` from the *raw*, unguarded value. The guard
therefore protected only two of the four places that instant reaches, and the
warning it logs — "discarding out-of-order certificate observation timestamp"
— was untrue: the value was still serialized to the API as the observation
instant of the certificate node, its SAN-sibling domain nodes, and the
`observed_in_ct`/`shares_san` edges.

That matters beyond cosmetics. `provenance.observed_at` is the field that
answers "when was this observed", it is emitted on every node and edge, and a
CT log entry is attacker-influenceable data: whoever obtains a certificate
influences what a log records about it. A future-dated observation is also
exactly the shape of contamination the dataset pipeline must never inherit —
see `ml/dataset/temporal.py`.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from domain.infrastructure.models import CertificateInfo, DnsRecord, InfrastructureGraph
from domain.infrastructure.provenance import EvidenceStatus
from providers.asn.interface import AsnResult
from providers.ct.interface import CertificateTransparencyResult, CertificateTransparencyStatus
from providers.dns.interface import DnsLookupResult
from providers.rdap.interface import RdapResult
from providers.source import EnrichmentSource
from providers.tls.interface import TlsInspectionResult
from services.enrichment.asn_coverage import AsnCoverage
from services.enrichment.models import EnrichmentResult
from services.graph.builder import GraphBuilder
from utils.clock import FixedClock

_NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
_HOSTNAME = "example.test"


def _certificate(issuer: str = "Example CA", serial: str = "01") -> CertificateInfo:
    return CertificateInfo(
        issuer=issuer,
        subject=f"CN={_HOSTNAME}",
        valid_from=_NOW - timedelta(days=30),
        valid_to=_NOW + timedelta(days=60),
        serial_number=serial,
        is_self_signed=False,
        days_until_expiry=60,
    )


def _ct_enrichment(observed_at: datetime | None) -> EnrichmentResult:
    """A CT-only enrichment whose log entry timestamp is under test.

    SANs include a sibling so the sibling domain node and both CT edges — the
    other three places the instant reaches — are exercised too, not just the
    certificate node.
    """
    ct = CertificateTransparencyResult(
        hostname=_HOSTNAME,
        certificate=_certificate(),
        san_names=[_HOSTNAME, "sibling.example.net"],
        certificate_id="ct-999",
        observed_at=observed_at,
        status=CertificateTransparencyStatus.AVAILABLE,
        source=EnrichmentSource(provider="crt_sh", retrieved_at=_NOW),
    )
    return EnrichmentResult(
        hostname=_HOSTNAME,
        dns=None,
        rdap=None,
        certificate_transparency=ct,
        asn_coverage=AsnCoverage(),
        live_tls=None,
    )


def _build(enrichment: EnrichmentResult) -> InfrastructureGraph:
    return GraphBuilder(clock=FixedClock(_NOW)).build(_HOSTNAME, enrichment)


def _entities(graph: InfrastructureGraph) -> list[object]:
    return [*graph.nodes, *graph.edges]


class TestCertificateTransparencyObservationInstant:
    @pytest.mark.parametrize(
        "observed_at",
        [
            _NOW + timedelta(days=3650),  # far future
            _NOW + timedelta(seconds=1),  # barely after collection
            _NOW,  # exactly at collection: not two distinct instants
        ],
        ids=["far_future", "just_after_collection", "exactly_at_collection"],
    )
    def test_an_unusable_log_timestamp_reaches_no_field_at_all(self, observed_at: datetime) -> None:
        """The guard must cover `provenance.observed_at`, not only `first_seen`.

        Fails against the pre-fix builder, which discarded the value from
        `first_seen`/`last_seen` and then handed the same raw value to
        `EvidenceProvenance.from_source` as `historical_at`.
        """
        graph = _build(_ct_enrichment(observed_at))

        offenders = [
            (entity.id, entity.provenance.observed_at)  # type: ignore[attr-defined]
            for entity in _entities(graph)
            if entity.provenance.observed_at is not None  # type: ignore[attr-defined]
            and entity.provenance.observed_at > _NOW  # type: ignore[attr-defined]
        ]
        assert offenders == [], f"observation instants after collection time: {offenders}"

        # ...and the value is nowhere else either.
        for entity in _entities(graph):
            assert entity.first_seen is None or entity.first_seen <= _NOW  # type: ignore[attr-defined]
            assert entity.last_seen is None or entity.last_seen <= _NOW  # type: ignore[attr-defined]

    def test_the_sibling_domain_and_both_ct_edges_are_covered_too(self) -> None:
        """Not just the certificate node — the raw instant previously reached
        the SAN-sibling domain node and the `observed_in_ct`/`shares_san`
        edges, which is three of the four affected entities."""
        graph = _build(_ct_enrichment(_NOW + timedelta(days=3650)))

        sibling = next(n for n in graph.nodes if n.id == "domain:sibling.example.net")
        assert sibling.provenance.observed_at == _NOW

        for relation in ("observed_in_ct", "shares_san"):
            edge = next(e for e in graph.edges if e.type.value == relation)
            assert edge.provenance.observed_at == _NOW, relation

    def test_a_legitimate_historical_timestamp_is_still_preserved(self) -> None:
        """The fix must not flatten real CT history into the retrieval time —
        a log entry genuinely predating our lookup is the normal case, and is
        the whole reason `EvidenceStatus.HISTORICAL` exists."""
        logged_at = _NOW - timedelta(days=45)
        graph = _build(_ct_enrichment(logged_at))

        cert = next(n for n in graph.nodes if n.type.value == "tls_certificate")
        assert cert.provenance.observed_at == logged_at
        assert cert.provenance.status is EvidenceStatus.HISTORICAL
        assert cert.first_seen == logged_at
        assert cert.last_seen == _NOW  # two genuinely distinct instants

    def test_an_absent_log_timestamp_falls_back_to_the_retrieval_instant(self) -> None:
        """Cert Spotter reports no entry timestamp at all. That is not an
        error, and must not become a null observation instant."""
        graph = _build(_ct_enrichment(None))

        cert = next(n for n in graph.nodes if n.type.value == "tls_certificate")
        assert cert.provenance.observed_at == _NOW
        assert cert.provenance.status is EvidenceStatus.HISTORICAL
        assert cert.last_seen is None  # only one instant is known


def _full_enrichment() -> EnrichmentResult:
    """Every provider present, so the invariants below run over a graph that
    actually contains one of each node and edge type."""
    source = EnrichmentSource(provider="dns_resolver", retrieved_at=_NOW)
    dns = DnsLookupResult(
        hostname=_HOSTNAME,
        records=[
            DnsRecord(type="A", value="203.0.113.10", ttl=300),
            DnsRecord(type="AAAA", value="2001:db8::1", ttl=300),
            DnsRecord(type="NS", value="ns1.example.net", ttl=3600),
        ],
        source=source,
    )
    rdap = RdapResult(
        hostname=_HOSTNAME,
        registrar="Example Registrar",
        registered_on=_NOW - timedelta(days=400),
        domain_age_days=400,
        source=EnrichmentSource(provider="rdap", retrieved_at=_NOW),
    )
    ct = CertificateTransparencyResult(
        hostname=_HOSTNAME,
        certificate=_certificate("Historical CA", "CT-1"),
        san_names=[_HOSTNAME, "sibling.example.net"],
        certificate_id="ct-1",
        observed_at=_NOW - timedelta(days=20),
        status=CertificateTransparencyStatus.AVAILABLE,
        source=EnrichmentSource(provider="crt_sh", retrieved_at=_NOW),
    )
    tls = TlsInspectionResult(
        hostname=_HOSTNAME,
        certificate=_certificate("Live CA", "TLS-1"),
        san_names=[_HOSTNAME, "other.example.org"],
        fingerprint_sha256="ab" * 32,
        peer_address="203.0.113.10",
        source=EnrichmentSource(provider="live_tls", retrieved_at=_NOW),
    )
    asn = AsnResult(
        ip_address="203.0.113.10",
        asn="AS64500",
        organization="Example Networks",
        source=EnrichmentSource(provider="team_cymru", retrieved_at=_NOW),
    )
    return EnrichmentResult(
        hostname=_HOSTNAME,
        dns=dns,
        rdap=rdap,
        certificate_transparency=ct,
        asn_coverage=AsnCoverage.of(asn),
        live_tls=tls,
    )


class TestGraphStructuralInvariants:
    """Property-style invariants that must hold for any graph the builder
    produces, whatever the providers returned."""

    def test_every_edge_endpoint_exists(self) -> None:
        graph = _build(_full_enrichment())
        node_ids = {n.id for n in graph.nodes}
        dangling = [(e.id, e.source, e.target) for e in graph.edges if e.source not in node_ids or e.target not in node_ids]
        assert dangling == []

    def test_no_duplicate_node_or_edge_ids(self) -> None:
        graph = _build(_full_enrichment())
        node_ids = [n.id for n in graph.nodes]
        edge_ids = [e.id for e in graph.edges]
        assert len(node_ids) == len(set(node_ids))
        assert len(edge_ids) == len(set(edge_ids))

    def test_no_self_loops(self) -> None:
        graph = _build(_full_enrichment())
        assert [e.id for e in graph.edges if e.source == e.target] == []

    def test_first_seen_never_exceeds_last_seen(self) -> None:
        graph = _build(_full_enrichment())
        for entity in _entities(graph):
            first, last = entity.first_seen, entity.last_seen  # type: ignore[attr-defined]
            if first is not None and last is not None:
                assert first <= last, entity.id  # type: ignore[attr-defined]

    def test_no_observation_instant_is_after_collection(self) -> None:
        graph = _build(_full_enrichment())
        for entity in _entities(graph):
            for value in (entity.first_seen, entity.last_seen, entity.provenance.observed_at):  # type: ignore[attr-defined]
                assert value is None or value <= _NOW, entity.id  # type: ignore[attr-defined]

    def test_every_evidence_source_is_in_the_allowed_vocabulary(self) -> None:
        allowed = {
            "target",
            "dns",
            "rdap",
            "live_tls",
            "certificate_transparency",
            "asn",
            "derived-from-observation",
        }
        graph = _build(_full_enrichment())
        for entity in _entities(graph):
            assert entity.provenance.source.value in allowed  # type: ignore[attr-defined]

    def test_a_failed_provider_creates_no_observational_entity(self) -> None:
        """Every provider absent except DNS: nothing may appear that only a
        missing provider could have established."""
        full = _full_enrichment()
        degraded = EnrichmentResult(
            hostname=_HOSTNAME,
            dns=full.dns,
            rdap=None,
            certificate_transparency=None,
            asn_coverage=AsnCoverage(),
            live_tls=None,
        )
        graph = _build(degraded)
        types = {n.type.value for n in graph.nodes}
        assert "registrar" not in types
        assert "asn" not in types
        assert "tls_certificate" not in types
        relations = {e.type.value for e in graph.edges}
        assert relations <= {"resolves_to", "delegated_to"}
