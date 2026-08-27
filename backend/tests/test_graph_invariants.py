"""Structural and temporal invariants of the graph builder that had no
permanent test.

Everything here was verified correct against the current implementation
during the graph-builder audit; these lock the behaviour in rather than fix
anything. They cover the gaps the existing suite did not:

  * determinism under input permutation — DNS answer order and SAN order both
    vary run to run against live infrastructure, and neither may change graph
    identity or content
  * cross-investigation isolation under concurrent construction, including two
    targets that genuinely share an IP, ASN, nameserver, registrar and
    certificate
  * SAN entries that are not DNS names at all (email, IP literal, URI,
    host:port) — a SAN list is chosen by whoever requested the certificate
  * comparison compatibility: a changed display label, provider identity or
    value spelling must not read as infrastructure change
  * `graph_at_time` node/edge consistency — a relationship must not be
    invented at T merely because both of its endpoints existed at T
"""

from __future__ import annotations

import asyncio
import itertools
from datetime import UTC, datetime, timedelta

import pytest

from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.models import (
    CertificateInfo,
    DnsRecord,
    InfrastructureEdge,
    InfrastructureGraph,
    InfrastructureNode,
)
from domain.infrastructure.provenance import EvidenceProvenance, EvidenceSource
from domain.investigation.comparison import _diff_edges, _diff_nodes
from ml.dataset.temporal import graph_at_time
from providers.asn.interface import AsnResult
from providers.dns.interface import DnsLookupResult
from providers.rdap.interface import RdapResult
from providers.source import EnrichmentSource
from providers.tls.interface import TlsInspectionResult
from services.enrichment.asn_coverage import AsnCoverage
from services.enrichment.models import EnrichmentResult
from services.graph.builder import GraphBuilder
from utils.clock import FixedClock

_NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
_CLOCK = FixedClock(_NOW)


def _source(provider: str) -> EnrichmentSource:
    return EnrichmentSource(provider=provider, retrieved_at=_NOW)


def _certificate(issuer: str = "Example CA", serial: str = "01") -> CertificateInfo:
    return CertificateInfo(
        issuer=issuer,
        subject="CN=example.test",
        valid_from=_NOW - timedelta(days=30),
        valid_to=_NOW + timedelta(days=60),
        serial_number=serial,
        is_self_signed=False,
        days_until_expiry=60,
    )


class TestDeterminismUnderInputPermutation:
    """DNS rotates answer order between queries and a certificate's SAN order
    is whatever the issuer emitted. Neither is semantic, so neither may change
    the graph's identity or content."""

    @staticmethod
    def _build(addresses: list[str], san_names: list[str]) -> InfrastructureGraph:
        dns = DnsLookupResult(
            hostname="example.test",
            records=[
                *(DnsRecord(type="A", value=a, ttl=300) for a in addresses),
                DnsRecord(type="NS", value="ns1.example.net", ttl=3600),
            ],
            source=_source("dns_resolver"),
        )
        tls = TlsInspectionResult(
            hostname="example.test",
            certificate=_certificate(),
            san_names=list(san_names),
            fingerprint_sha256="ab" * 32,
            source=_source("live_tls"),
        )
        coverage = AsnCoverage.of(
            *(
                AsnResult(ip_address=a, asn="AS64500", organization="Org", source=_source("asn"))
                for a in addresses
            )
        )
        enrichment = EnrichmentResult(
            hostname="example.test",
            dns=dns,
            rdap=None,
            certificate_transparency=None,
            asn_coverage=coverage,
            live_tls=tls,
        )
        return GraphBuilder(clock=_CLOCK).build("example.test", enrichment)

    _ADDRESSES = ["203.0.113.7", "198.51.100.9", "2001:db8::1"]
    _SANS = ["example.test", "a.example.net", "b.example.net"]

    def test_dns_answer_order_never_changes_graph_identity_or_content(self) -> None:
        baseline = self._build(self._ADDRESSES, self._SANS)
        expected_nodes = {n.id for n in baseline.nodes}
        expected_edges = {e.id for e in baseline.edges}

        for permutation in itertools.permutations(self._ADDRESSES):
            graph = self._build(list(permutation), self._SANS)
            assert {n.id for n in graph.nodes} == expected_nodes, permutation
            assert {e.id for e in graph.edges} == expected_edges, permutation
            assert len(graph.nodes) == len(baseline.nodes)
            assert len(graph.edges) == len(baseline.edges)

    def test_san_order_never_changes_graph_identity_or_content(self) -> None:
        baseline = self._build(self._ADDRESSES, self._SANS)
        expected_nodes = {n.id for n in baseline.nodes}
        expected_edges = {e.id for e in baseline.edges}

        for permutation in itertools.permutations(self._SANS):
            graph = self._build(self._ADDRESSES, list(permutation))
            assert {n.id for n in graph.nodes} == expected_nodes, permutation
            assert {e.id for e in graph.edges} == expected_edges, permutation

    def test_edge_endpoints_are_identical_across_permutations(self) -> None:
        """Not just the id set — the actual topology, keyed by id."""
        baseline = {e.id: (e.source, e.target, e.type) for e in self._build(self._ADDRESSES, self._SANS).edges}
        for permutation in itertools.permutations(self._ADDRESSES):
            graph = self._build(list(permutation), self._SANS)
            assert {e.id: (e.source, e.target, e.type) for e in graph.edges} == baseline


def _shared_infrastructure_enrichment(hostname: str) -> EnrichmentResult:
    """Two different targets, deliberately sharing every non-domain entity."""
    return EnrichmentResult(
        hostname=hostname,
        dns=DnsLookupResult(
            hostname=hostname,
            records=[
                DnsRecord(type="A", value="198.51.100.7", ttl=300),
                DnsRecord(type="NS", value="ns1.shared.test", ttl=3600),
            ],
            source=_source("dns_resolver"),
        ),
        rdap=RdapResult(
            hostname=hostname,
            registrar="Shared Registrar",
            registrar_id="99",
            registered_on=_NOW - timedelta(days=300),
            domain_age_days=300,
            source=_source("rdap"),
        ),
        certificate_transparency=None,
        asn_coverage=AsnCoverage.of(
            AsnResult(
                ip_address="198.51.100.7", asn="AS64500", organization="Shared", source=_source("asn")
            )
        ),
        live_tls=TlsInspectionResult(
            hostname=hostname,
            certificate=_certificate("Shared CA", "SER-1"),
            san_names=[hostname],
            fingerprint_sha256="ee" * 32,
            source=_source("live_tls"),
        ),
    )


class TestCrossInvestigationIsolation:
    """Two investigations sharing real infrastructure must share *canonical
    ids* — that is the point of deterministic identity — but never share
    mutable graph state, and never leak one target's evidence into the
    other's graph."""

    async def test_concurrently_built_graphs_share_ids_but_not_objects(self) -> None:
        async def build(hostname: str) -> InfrastructureGraph:
            await asyncio.sleep(0)  # force interleaving
            return GraphBuilder(clock=_CLOCK).build(hostname, _shared_infrastructure_enrichment(hostname))

        a, b = await asyncio.gather(build("a.test"), build("b.test"))

        assert a is not b
        assert not any(x is y for x in a.nodes for y in b.nodes)
        assert not any(x is y for x in a.edges for y in b.edges)

        shared = {n.id for n in a.nodes} & {n.id for n in b.nodes}
        assert shared == {
            "ip:198.51.100.7",
            "asn:AS64500",
            "nameserver:ns1.shared.test",
            "registrar:iana-99",
            "certificate:ctid-" + "ee" * 32,
        }

    async def test_neither_graph_contains_the_other_target(self) -> None:
        a = GraphBuilder(clock=_CLOCK).build("a.test", _shared_infrastructure_enrichment("a.test"))
        b = GraphBuilder(clock=_CLOCK).build("b.test", _shared_infrastructure_enrichment("b.test"))

        assert "b.test" not in a.model_dump_json()
        assert "a.test" not in b.model_dump_json()
        assert [n.label for n in a.nodes if n.is_subject] == ["a.test"]
        assert [n.label for n in b.nodes if n.is_subject] == ["b.test"]


class TestSanEntriesThatAreNotDnsNames:
    """A SAN list is chosen by whoever requested the certificate and recorded
    by a CT log without validating that every entry names a host. None of
    these may become a Domain node — that would be this service asserting
    infrastructure that cannot exist."""

    @staticmethod
    def _domain_labels(san_names: list[str]) -> set[str]:
        enrichment = EnrichmentResult(
            hostname="example.test",
            dns=None,
            rdap=None,
            certificate_transparency=None,
            asn_coverage=AsnCoverage(),
            live_tls=TlsInspectionResult(
                hostname="example.test",
                certificate=_certificate(),
                san_names=san_names,
                fingerprint_sha256="cc" * 32,
                source=_source("live_tls"),
            ),
        )
        graph = GraphBuilder(clock=_CLOCK).build("example.test", enrichment)
        return {n.label for n in graph.nodes if n.type is NodeType.DOMAIN}

    @pytest.mark.parametrize(
        "entry",
        [
            "admin@example.com",  # rfc822Name
            "192.0.2.1",  # iPAddress
            "2001:db8::1",  # iPAddress, v6
            "https://evil.test/path",  # uniformResourceIdentifier
            "example.com:443",  # host:port, not a hostname
            "not a hostname!",
            "-",
            "a..b.com",  # empty label
            "localhost",  # single label
        ],
    )
    def test_a_non_dns_san_entry_never_becomes_a_domain_node(self, entry: str) -> None:
        labels = self._domain_labels(["example.test", entry])
        assert labels == {"example.test"}, f"{entry!r} produced {labels - {'example.test'}}"

    def test_valid_entries_alongside_invalid_ones_still_become_nodes(self) -> None:
        """The filter must reject entries, not give up on the whole list."""
        labels = self._domain_labels(
            ["example.test", "admin@example.com", "legit.example.net", "192.0.2.1", "münchen.de"]
        )
        assert labels == {"example.test", "legit.example.net", "xn--mnchen-3ya.de"}


class TestComparisonCompatibility:
    """`compare_investigations` diffs by canonical id. A re-run that differs
    only in presentation or in which provider answered must not read as
    infrastructure having changed."""

    @staticmethod
    def _build(asn_value: str, organization: str, provider: str) -> InfrastructureGraph:
        enrichment = EnrichmentResult(
            hostname="example.test",
            dns=DnsLookupResult(
                hostname="example.test",
                records=[DnsRecord(type="A", value="198.51.100.7", ttl=300)],
                source=_source("dns_resolver"),
            ),
            rdap=None,
            certificate_transparency=None,
            asn_coverage=AsnCoverage.of(
                AsnResult(
                    ip_address="198.51.100.7",
                    asn=asn_value,
                    organization=organization,
                    source=_source(provider),
                )
            ),
            live_tls=None,
        )
        return GraphBuilder(clock=_CLOCK).build("example.test", enrichment)

    def test_label_provider_and_spelling_changes_are_not_infrastructure_changes(self) -> None:
        earlier = self._build("AS64500", "Example Networks", "team_cymru")
        later = self._build("as 64500", "COMPLETELY DIFFERENT LABEL", "some_other_provider")

        added_nodes, removed_nodes, unchanged_nodes = _diff_nodes(earlier, later)
        added_edges, removed_edges, unchanged_edges = _diff_edges(earlier, later)

        assert added_nodes == [] and removed_nodes == []
        assert added_edges == [] and removed_edges == []
        assert unchanged_nodes == len(earlier.nodes)
        assert unchanged_edges == len(earlier.edges)

    def test_a_genuine_infrastructure_change_is_still_detected(self) -> None:
        """Negative control: the diff must not be blind."""
        earlier = self._build("AS64500", "Example Networks", "team_cymru")
        later = self._build("AS13335", "Example Networks", "team_cymru")

        added_nodes, removed_nodes, _ = _diff_nodes(earlier, later)
        assert [n.id for n in added_nodes] == ["asn:AS13335"]
        assert [n.id for n in removed_nodes] == ["asn:AS64500"]


def _temporal_provenance() -> EvidenceProvenance:
    return EvidenceProvenance.from_source(EvidenceSource.DNS, _source("dns_resolver"))


def _node(node_id: str, first_seen: datetime | None) -> InfrastructureNode:
    return InfrastructureNode(
        id=node_id,
        type=NodeType.DOMAIN,
        label=node_id,
        first_seen=first_seen,
        provenance=_temporal_provenance(),
    )


def _edge(edge_id: str, source: str, target: str, first_seen: datetime | None) -> InfrastructureEdge:
    return InfrastructureEdge(
        id=edge_id,
        source=source,
        target=target,
        type=EdgeType.RESOLVES_TO,
        first_seen=first_seen,
        provenance=_temporal_provenance(),
    )


class TestGraphAtTimeNodeEdgeConsistency:
    """A relationship is its own observation. Both endpoints existing at `T`
    is not evidence that the relationship did."""

    def test_a_future_edge_between_two_past_nodes_is_not_invented(self) -> None:
        past = _NOW - timedelta(days=10)
        graph = InfrastructureGraph(
            nodes=[_node("a", past), _node("b", past)],
            edges=[_edge("e1", "a", "b", _NOW + timedelta(days=10))],
        )
        result = graph_at_time(graph, _NOW)

        assert {n.id for n in result.graph.nodes} == {"a", "b"}
        assert result.graph.edges == []
        assert result.excluded_edge_count == 1

    def test_an_edge_is_dropped_when_an_endpoint_is_not_yet_observed(self) -> None:
        graph = InfrastructureGraph(
            nodes=[_node("a", _NOW - timedelta(days=10)), _node("b", _NOW + timedelta(days=10))],
            edges=[_edge("e1", "a", "b", _NOW - timedelta(days=10))],
        )
        result = graph_at_time(graph, _NOW)

        assert {n.id for n in result.graph.nodes} == {"a"}
        assert result.graph.edges == [], "an edge must never outlive its endpoint"

    @pytest.mark.parametrize(
        "offset_days,expected_present",
        [(-1, True), (0, True), (1, False)],
        ids=["before_T", "exactly_T", "after_T"],
    )
    def test_the_boundary_is_inclusive_of_the_reference_time(
        self, offset_days: int, expected_present: bool
    ) -> None:
        graph = InfrastructureGraph(nodes=[_node("a", _NOW + timedelta(days=offset_days))], edges=[])
        result = graph_at_time(graph, _NOW)
        assert bool(result.graph.nodes) is expected_present

    def test_filtering_never_produces_a_dangling_edge(self) -> None:
        """Property over every combination of node/edge observation times."""
        times = [None, _NOW - timedelta(days=5), _NOW, _NOW + timedelta(days=5)]
        for a_time, b_time, edge_time in itertools.product(times, repeat=3):
            graph = InfrastructureGraph(
                nodes=[_node("a", a_time), _node("b", b_time)],
                edges=[_edge("e1", "a", "b", edge_time)],
            )
            result = graph_at_time(graph, _NOW)
            visible = {n.id for n in result.graph.nodes}
            for edge in result.graph.edges:
                assert edge.source in visible and edge.target in visible
                assert edge.first_seen is None or edge.first_seen <= _NOW
