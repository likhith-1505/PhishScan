"""Regression tests for the fixture-leakage bug class.

The defect these exist to prevent was not "one wrong IP". It was that
`GraphBuilder` labelled every node with a hardcoded evidence *category*
chosen by which branch of the builder ran, and discarded the provider
identity that would have distinguished a fabricated value from a resolved
one. `MockDnsProvider`'s invented address and `RealDnsProvider`'s resolved
address serialized to byte-identical JSON, so no consumer — the UI, a
report, a reviewer reading the API response — could tell them apart.

Each test below fails if that property is reintroduced in any form.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.models import CertificateInfo, DnsRecord
from domain.infrastructure.provenance import EvidenceStatus
from providers.asn.interface import AsnResult
from providers.ct.interface import CertificateTransparencyResult
from providers.dns.interface import DnsLookupResult
from providers.rdap.interface import RdapResult
from providers.source import EnrichmentSource
from providers.tls.interface import TlsInspectionResult
from services.enrichment.asn_coverage import AsnCoverage
from services.enrichment.models import EnrichmentResult
from services.graph.builder import GraphBuilder, subject_node_id
from utils.clock import FixedClock

_NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


def _source(provider: str) -> EnrichmentSource:
    return EnrichmentSource(provider=provider, retrieved_at=_NOW)


def _certificate(issuer: str, serial: str = "01") -> CertificateInfo:
    return CertificateInfo(
        issuer=issuer,
        subject="example.test",
        valid_from=_NOW - timedelta(days=30),
        valid_to=_NOW + timedelta(days=60),
        serial_number=serial,
        is_self_signed=False,
        days_until_expiry=60,
    )


def _enrichment(
    hostname: str = "example.test",
    *,
    dns_provider: str | None = "dns_resolver",
    rdap_provider: str | None = "rdap",
    ct_provider: str | None = "crt_sh",
    asn_provider: str | None = "team_cymru",
    tls_provider: str | None = "live_tls",
    addresses: tuple[str, ...] = ("203.0.113.10",),
    nameservers: tuple[str, ...] = ("ns1.example.test",),
    registrar: str = "Example Registrar",
    ct_issuer: str = "Historical CA",
    tls_issuer: str = "Live CA",
    ct_sans: tuple[str, ...] = (),
    asn: str = "AS64500",
) -> EnrichmentResult:
    """Assemble an enrichment with each provider independently present or absent."""
    dns = (
        DnsLookupResult(
            hostname=hostname,
            records=[
                *(DnsRecord(type="A", value=a, ttl=300) for a in addresses),
                *(DnsRecord(type="NS", value=n, ttl=3600) for n in nameservers),
            ],
            source=_source(dns_provider),
        )
        if dns_provider
        else None
    )
    rdap = (
        RdapResult(
            hostname=hostname,
            registrar=registrar,
            registered_on=_NOW - timedelta(days=400),
            domain_age_days=400,
            source=_source(rdap_provider),
        )
        if rdap_provider
        else None
    )
    ct = (
        CertificateTransparencyResult(
            hostname=hostname,
            certificate=_certificate(ct_issuer, serial=f"CT-{hostname}"),
            san_names=[hostname, *ct_sans],
            related_domains=list(ct_sans),
            certificate_id=f"ct-{hostname}",
            observed_at=_NOW - timedelta(days=10),
            source=_source(ct_provider),
        )
        if ct_provider
        else None
    )
    asn = (
        AsnResult(
            ip_address=addresses[0],
            asn=asn,
            organization="Example Networks",
            source=_source(asn_provider),
        )
        if asn_provider and addresses
        else None
    )
    tls = (
        TlsInspectionResult(
            hostname=hostname,
            certificate=_certificate(tls_issuer, serial=f"TLS-{hostname}"),
            san_names=[hostname],
            fingerprint_sha256=f"{abs(hash(hostname)):064x}"[:64],
            negotiated_protocol="TLSv1.3",
            peer_address=addresses[0] if addresses else None,
            source=_source(tls_provider),
        )
        if tls_provider
        else None
    )
    return EnrichmentResult(
        hostname=hostname,
        dns=dns,
        rdap=rdap,
        certificate_transparency=ct,
        asn_coverage=AsnCoverage.of(asn) if asn else AsnCoverage(),
        live_tls=tls,
    )


def _build(enrichment: EnrichmentResult, hostname: str = "example.test"):
    return GraphBuilder(clock=FixedClock(_NOW)).build(hostname, enrichment)


class TestProvenanceIsDerivedFromTheProvider:
    """The core invariant. A category label alone can never distinguish these."""

    def test_simulated_providers_produce_simulated_nodes(self) -> None:
        graph = _build(
            _enrichment(
                dns_provider="mock_dns",
                rdap_provider="mock_rdap",
                ct_provider="mock_ct",
                asn_provider="mock_asn",
                tls_provider="mock_tls",
            )
        )
        for node in graph.nodes:
            if node.is_subject:
                continue  # the submitted target, not provider evidence
            assert node.provenance.status is EvidenceStatus.SIMULATED, f"{node.id} not marked simulated"
            assert node.provenance.provider is not None
            assert node.provenance.provider.startswith("mock_")

    def test_real_providers_produce_observed_or_historical_nodes(self) -> None:
        graph = _build(_enrichment())
        for node in graph.nodes:
            assert node.provenance.status is not EvidenceStatus.SIMULATED
            if node.provenance.provider is not None:
                assert not node.provenance.provider.startswith("mock_")

    def test_the_same_graph_shape_carries_different_provenance_per_mode(self) -> None:
        """The exact failure mode: identical topology, and the *only* thing
        that can tell them apart is the provenance."""
        real = _build(_enrichment())
        simulated = _build(
            _enrichment(
                dns_provider="mock_dns",
                rdap_provider="mock_rdap",
                ct_provider="mock_ct",
                asn_provider="mock_asn",
                tls_provider="mock_tls",
            )
        )
        assert {n.type for n in real.nodes} == {n.type for n in simulated.nodes}
        assert {e.type for e in real.edges} == {e.type for e in simulated.edges}

        real_statuses = {n.provenance.status for n in real.nodes}
        simulated_statuses = {n.provenance.status for n in simulated.nodes}
        assert EvidenceStatus.SIMULATED not in real_statuses
        assert EvidenceStatus.SIMULATED in simulated_statuses

    def test_every_node_and_edge_carries_a_provider_or_a_reason_not_to(self) -> None:
        graph = _build(_enrichment(ct_sans=("sibling.test",)))
        for node in graph.nodes:
            if node.provenance.provider is None:
                # Only the submitted target and derived facts may lack one.
                assert node.provenance.status in {EvidenceStatus.OBSERVED, EvidenceStatus.DERIVED}
                assert node.provenance.source.value in {"target", "derived-from-observation"} or node.is_subject
        for edge in graph.edges:
            if edge.provenance.provider is None:
                assert edge.provenance.status is EvidenceStatus.DERIVED


class TestEvidenceIsTargetDependent:
    """Phases 6/7/11: nothing may be fixed across targets."""

    @pytest.mark.parametrize(
        "field,extract",
        [
            ("ip", lambda g: {n.label for n in g.nodes if n.type is NodeType.IP}),
            ("nameserver", lambda g: {n.label for n in g.nodes if n.type is NodeType.NAMESERVER}),
            ("registrar", lambda g: {n.label for n in g.nodes if n.type is NodeType.REGISTRAR}),
            ("certificate", lambda g: {n.label for n in g.nodes if n.type is NodeType.TLS_CERTIFICATE}),
        ],
    )
    def test_different_evidence_produces_different_graphs(self, field: str, extract) -> None:
        a = _build(
            _enrichment(
                "a.test",
                addresses=("203.0.113.1",),
                nameservers=("ns1.a-provider.test",),
                registrar="Registrar A",
                tls_issuer="CA A",
                ct_issuer="CT A",
            ),
            "a.test",
        )
        b = _build(
            _enrichment(
                "b.test",
                addresses=("198.51.100.2",),
                nameservers=("ns1.b-provider.test",),
                registrar="Registrar B",
                tls_issuer="CA B",
                ct_issuer="CT B",
            ),
            "b.test",
        )
        assert extract(a) and extract(b), f"no {field} nodes were built at all"
        assert extract(a).isdisjoint(extract(b)), f"{field} evidence was shared between targets"

    def test_no_node_survives_from_one_investigation_into_the_next(self) -> None:
        """Phase 12: the builder must hold no state between calls."""
        builder = GraphBuilder(clock=FixedClock(_NOW))
        first = builder.build(
            "a.test",
            _enrichment(
                "a.test",
                addresses=("203.0.113.1",),
                nameservers=("ns1.a.test",),
                registrar="Registrar A",
                asn="AS64501",
            ),
        )
        second = builder.build(
            "b.test",
            _enrichment(
                "b.test",
                addresses=("198.51.100.2",),
                nameservers=("ns1.b.test",),
                registrar="Registrar B",
                asn="AS64502",
            ),
        )

        # Wholly disjoint evidence in, wholly disjoint graphs out. Node ids are
        # deterministic from the entity, so any overlap here would mean one
        # investigation's infrastructure appearing inside another's.
        assert {n.id for n in first.nodes}.isdisjoint({n.id for n in second.nodes})
        assert not any(n.label == "203.0.113.1" for n in second.nodes)
        assert not any(n.label == "198.51.100.2" for n in first.nodes)

    def test_graph_objects_are_not_shared_between_targets(self) -> None:
        """Phase 17.8: frozen models make aliasing harmless, but identity
        sharing would still mean one investigation could describe another's
        infrastructure."""
        builder = GraphBuilder(clock=FixedClock(_NOW))
        first = builder.build("a.test", _enrichment("a.test"))
        second = builder.build("a.test", _enrichment("a.test"))
        assert first is not second
        assert all(a is not b for a in first.nodes for b in second.nodes)


class TestLiveTlsAndCertificateTransparencyStaySeparate:
    """Phase 5: the defect that reported a Let's Encrypt issuer for a domain
    serving a Google Trust Services certificate."""

    def test_presents_cert_comes_only_from_a_live_handshake(self) -> None:
        graph = _build(_enrichment())
        presents = [e for e in graph.edges if e.type is EdgeType.PRESENTS_CERT]
        assert len(presents) == 1
        assert presents[0].provenance.source.value == "live_tls"

    def test_a_ct_entry_never_becomes_the_live_certificate(self) -> None:
        """The single most important assertion here: with no live TLS, the
        graph must have no PRESENTS_CERT edge at all rather than promoting
        the CT record into the gap."""
        graph = _build(_enrichment(tls_provider=None))
        assert not any(e.type is EdgeType.PRESENTS_CERT for e in graph.edges)
        ct_edges = [e for e in graph.edges if e.type is EdgeType.OBSERVED_IN_CT]
        assert len(ct_edges) == 1
        assert ct_edges[0].provenance.status is EvidenceStatus.HISTORICAL

    def test_a_ct_entry_cannot_overwrite_a_differing_live_certificate(self) -> None:
        graph = _build(_enrichment(tls_issuer="Live CA", ct_issuer="Old CA"))
        live = next(e for e in graph.edges if e.type is EdgeType.PRESENTS_CERT)
        ct = next(e for e in graph.edges if e.type is EdgeType.OBSERVED_IN_CT)
        assert live.target != ct.target

        live_node = next(n for n in graph.nodes if n.id == live.target)
        ct_node = next(n for n in graph.nodes if n.id == ct.target)
        assert live_node.label == "Live CA"
        assert ct_node.label == "Old CA"
        assert live_node.metadata["description"] == "Live TLS certificate"
        assert ct_node.metadata["description"] == "Certificate transparency record"

    def test_ct_evidence_is_marked_historical_not_observed(self) -> None:
        graph = _build(_enrichment())
        ct_node = next(
            n
            for n in graph.nodes
            if n.type is NodeType.TLS_CERTIFICATE and n.provenance.source.value == "certificate_transparency"
        )
        assert ct_node.provenance.status is EvidenceStatus.HISTORICAL
        # ...and dated by the log's own observation, not by when we read it.
        assert ct_node.provenance.observed_at == _NOW - timedelta(days=10)

    def test_live_certificate_records_the_endpoint_that_served_it(self) -> None:
        graph = _build(_enrichment(addresses=("203.0.113.10",)))
        live = next(
            n
            for n in graph.nodes
            if n.type is NodeType.TLS_CERTIFICATE and n.provenance.source.value == "live_tls"
        )
        assert live.metadata["peer_address"] == "203.0.113.10"
        assert live.metadata["fingerprint_sha256"] == f"{abs(hash('example.test')):064x}"[:64]


class TestMissingEvidenceIsAbsentNotFabricated:
    """Phase 4: a failed provider reduces the graph; it never fills it in."""

    @pytest.mark.parametrize(
        "disabled,absent_type",
        [
            ("dns_provider", NodeType.IP),
            ("rdap_provider", NodeType.REGISTRAR),
            ("asn_provider", NodeType.ASN),
        ],
    )
    def test_a_failed_provider_contributes_no_nodes(self, disabled: str, absent_type: NodeType) -> None:
        graph = _build(_enrichment(**{disabled: None}))
        assert not any(n.type is absent_type for n in graph.nodes)

    def test_a_total_enrichment_failure_leaves_only_the_target(self) -> None:
        graph = _build(
            _enrichment(
                dns_provider=None, rdap_provider=None, ct_provider=None, asn_provider=None, tls_provider=None
            )
        )
        assert len(graph.nodes) == 1
        assert graph.nodes[0].is_subject
        assert graph.edges == []

    def test_a_provider_result_with_no_source_is_not_claimed_as_observed(self) -> None:
        """A result that arrives without identifying its provider is not
        evidence anyone can vouch for, so it must not be reported as observed."""
        enrichment = _enrichment()
        stripped = enrichment.model_copy(
            update={"dns": enrichment.dns.model_copy(update={"source": None})}  # type: ignore[union-attr]
        )
        graph = _build(stripped)
        ip_node = next(n for n in graph.nodes if n.type is NodeType.IP)
        assert ip_node.provenance.status is EvidenceStatus.UNAVAILABLE
        assert ip_node.provenance.provider is None


class TestRelationshipsMatchTheirEvidence:
    """Phase 8: every edge must be backed by something a provider reported."""

    def test_resolves_to_targets_only_addresses_dns_returned(self) -> None:
        graph = _build(_enrichment(addresses=("203.0.113.10", "203.0.113.11")))
        subject = subject_node_id("example.test")
        resolved = {
            next(n for n in graph.nodes if n.id == e.target).label
            for e in graph.edges
            if e.type is EdgeType.RESOLVES_TO and e.source == subject
        }
        assert resolved == {"203.0.113.10", "203.0.113.11"}

    def test_announced_by_attaches_only_to_the_ip_the_lookup_covered(self) -> None:
        graph = _build(_enrichment(addresses=("203.0.113.10", "203.0.113.11")))
        announced = [e for e in graph.edges if e.type is EdgeType.ANNOUNCED_BY]
        assert len(announced) == 1
        source_node = next(n for n in graph.nodes if n.id == announced[0].source)
        assert source_node.label == "203.0.113.10"  # the address AsnResult names

    def test_derived_relationships_claim_no_provider(self) -> None:
        graph = _build(_enrichment(ct_sans=("sibling.test",)))
        derived = [e for e in graph.edges if e.type is EdgeType.STRUCTURALLY_IDENTICAL_TO]
        assert derived
        for edge in derived:
            assert edge.provenance.status is EvidenceStatus.DERIVED
            assert edge.provenance.provider is None

    def test_a_san_sibling_inherits_the_provenance_of_the_certificate_that_named_it(self) -> None:
        graph = _build(
            _enrichment(ct_provider="mock_ct", tls_provider=None, ct_sans=("sibling.test",))
        )
        sibling = next(n for n in graph.nodes if n.label == "sibling.test")
        assert sibling.provenance.status is EvidenceStatus.SIMULATED


class TestLegacyPersistedRecords:
    """Records written before `provenance` existed must still load.

    Making the field required is what stops new code from omitting it — but
    the same strictness would otherwise make every already-persisted
    investigation unreadable, which is a data-loss bug, not a safety
    property. The migration reports UNAVAILABLE rather than OBSERVED: a
    legacy record stored only the evidence category, which is precisely the
    thing that cannot distinguish resolved infrastructure from fabricated
    infrastructure, so claiming either would be an assertion the stored data
    does not support.
    """

    def test_a_legacy_node_loads_and_is_not_claimed_as_observed(self) -> None:
        from domain.infrastructure.models import InfrastructureNode

        node = InfrastructureNode.model_validate(
            {"id": "ip:1.2.3.4", "type": "ip", "label": "1.2.3.4", "evidence_source": "dns"}
        )
        assert node.provenance.status is EvidenceStatus.UNAVAILABLE
        assert node.provenance.source.value == "dns"
        assert node.provenance.provider is None

    def test_a_legacy_edge_keeps_its_derived_category(self) -> None:
        from domain.infrastructure.models import InfrastructureEdge

        edge = InfrastructureEdge.model_validate(
            {
                "id": "e1",
                "source": "a",
                "target": "b",
                "type": "structurally_identical_to",
                "evidence_source": "derived-from-observation",
            }
        )
        assert edge.provenance.source.value == "derived-from-observation"
        assert edge.provenance.status is EvidenceStatus.UNAVAILABLE

    def test_new_code_still_cannot_omit_provenance(self) -> None:
        """The migration must not become a default. It fires only when the
        old key is present, which nothing this build writes."""
        import pydantic

        from domain.infrastructure.models import InfrastructureNode

        with pytest.raises(pydantic.ValidationError):
            InfrastructureNode.model_validate({"id": "x", "type": "ip", "label": "x"})

    def test_an_unrecognised_legacy_category_still_loads(self) -> None:
        from domain.infrastructure.models import InfrastructureNode

        node = InfrastructureNode.model_validate(
            {"id": "x", "type": "ip", "label": "x", "evidence_source": "something-we-never-emitted"}
        )
        assert node.provenance.status is EvidenceStatus.UNAVAILABLE
