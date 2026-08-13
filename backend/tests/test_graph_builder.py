from __future__ import annotations

from datetime import UTC, datetime

from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.models import CertificateInfo, DnsRecord
from domain.investigation.enums import SignalSeverity
from providers.asn.interface import AsnResult
from providers.ct.interface import CertificateTransparencyResult
from providers.dns.interface import DnsLookupResult
from services.enrichment.models import EnrichmentResult
from services.graph.builder import SUBJECT_NODE_ID, GraphBuilder
from utils.clock import FixedClock

_NOW = datetime(2026, 1, 1, tzinfo=UTC)


def _empty_enrichment(hostname: str) -> EnrichmentResult:
    return EnrichmentResult(hostname=hostname, dns=None, rdap=None, certificate_transparency=None, asn=None)


class TestGraphBuilder:
    def test_always_includes_the_subject_domain_node(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        graph = builder.build("example.com", _empty_enrichment("example.com"))

        subject_nodes = [n for n in graph.nodes if n.id == SUBJECT_NODE_ID]
        assert len(subject_nodes) == 1
        assert subject_nodes[0].type == NodeType.DOMAIN
        assert subject_nodes[0].is_subject is True
        assert subject_nodes[0].label == "example.com"

    def test_missing_enrichment_produces_a_bare_graph(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        graph = builder.build("example.com", _empty_enrichment("example.com"))

        assert len(graph.nodes) == 1
        assert len(graph.edges) == 0

    def test_dns_result_adds_ip_node_and_resolves_to_edge(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "dns": DnsLookupResult(
                    hostname="example.com", records=[DnsRecord(type="A", value="1.2.3.4", ttl=300)]
                )
            }
        )

        graph = builder.build("example.com", enrichment)

        ip_nodes = [n for n in graph.nodes if n.type == NodeType.IP]
        assert len(ip_nodes) == 1
        assert ip_nodes[0].label == "1.2.3.4"
        assert any(e.type == EdgeType.RESOLVES_TO and e.source == SUBJECT_NODE_ID for e in graph.edges)

    def test_asn_only_links_to_ip_when_an_ip_exists(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        enrichment = _empty_enrichment("example.com").model_copy(
            update={"asn": AsnResult(ip_address="1.2.3.4", asn="AS123", organization="Example Org")}
        )

        graph = builder.build("example.com", enrichment)

        assert any(n.type == NodeType.ASN for n in graph.nodes)
        # No IP was resolved, so there's nothing for the ASN to be "announced by" from.
        assert not any(e.type == EdgeType.ANNOUNCED_BY for e in graph.edges)

    def test_self_signed_certificate_is_flagged_high_risk(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        certificate = CertificateInfo(
            issuer="Self-signed",
            subject="example.com",
            valid_from=_NOW,
            valid_to=_NOW,
            serial_number="ABC123",
            is_self_signed=True,
            days_until_expiry=4,
        )
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "certificate_transparency": CertificateTransparencyResult(
                    hostname="example.com", certificate=certificate, related_domains=[]
                )
            }
        )

        graph = builder.build("example.com", enrichment)

        cert_node = next(n for n in graph.nodes if n.type == NodeType.TLS_CERTIFICATE)
        assert cert_node.severity == SignalSeverity.HIGH_RISK

    def test_related_domains_become_structurally_identical_to_edges(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        enrichment = _empty_enrichment("evil-example.xyz").model_copy(
            update={
                "certificate_transparency": CertificateTransparencyResult(
                    hostname="evil-example.xyz",
                    certificate=None,
                    related_domains=["evil-example-secure.xyz", "evil-example-verify.xyz"],
                )
            }
        )

        graph = builder.build("evil-example.xyz", enrichment)

        sibling_edges = [e for e in graph.edges if e.type == EdgeType.STRUCTURALLY_IDENTICAL_TO]
        assert len(sibling_edges) == 2
        sibling_nodes = [n for n in graph.nodes if not n.is_subject and n.type == NodeType.DOMAIN]
        assert {n.label for n in sibling_nodes} == {"evil-example-secure.xyz", "evil-example-verify.xyz"}
        assert all(n.severity == SignalSeverity.SUSPICIOUS for n in sibling_nodes)

    def test_apply_subject_severity_returns_a_new_graph_without_mutating_the_original(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        graph = builder.build("example.com", _empty_enrichment("example.com"))

        updated = builder.apply_subject_severity(graph, SignalSeverity.CRITICAL)

        subject_before = next(n for n in graph.nodes if n.id == SUBJECT_NODE_ID)
        subject_after = next(n for n in updated.nodes if n.id == SUBJECT_NODE_ID)
        assert subject_before.severity is None
        assert subject_after.severity == SignalSeverity.CRITICAL
