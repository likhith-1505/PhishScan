from __future__ import annotations

from datetime import UTC, datetime

from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.identity import (
    asn_node_id,
    certificate_node_id,
    ip_node_id,
    nameserver_node_id,
    registrar_node_id,
)
from domain.infrastructure.models import CertificateInfo, DnsRecord
from domain.investigation.enums import SignalSeverity
from providers.asn.interface import AsnResult
from providers.ct.interface import CertificateTransparencyResult
from providers.dns.interface import DnsLookupResult
from providers.rdap.interface import RdapResult
from providers.source import EnrichmentSource
from services.enrichment.asn_coverage import AsnCoverage
from services.enrichment.models import EnrichmentResult
from services.graph.builder import GraphBuilder, subject_node_id
from utils.clock import FixedClock

_NOW = datetime(2026, 1, 1, tzinfo=UTC)
_EARLIER = datetime(2025, 6, 1, tzinfo=UTC)


def _source(provider: str, retrieved_at: datetime = _NOW) -> EnrichmentSource:
    return EnrichmentSource(provider=provider, retrieved_at=retrieved_at)


def _empty_enrichment(hostname: str) -> EnrichmentResult:
    return EnrichmentResult(
        hostname=hostname, dns=None, rdap=None, certificate_transparency=None, asn_coverage=AsnCoverage()
    )


class TestGraphBuilder:
    def test_always_includes_the_subject_domain_node(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        graph = builder.build("example.com", _empty_enrichment("example.com"))

        subject_nodes = [n for n in graph.nodes if n.is_subject]
        assert len(subject_nodes) == 1
        assert subject_nodes[0].id == subject_node_id("example.com")
        assert subject_nodes[0].type == NodeType.DOMAIN
        assert subject_nodes[0].label == "example.com"

    def test_subject_node_carries_domain_age_metadata_when_rdap_available(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "rdap": RdapResult(
                    hostname="example.com",
                    registrar=None,
                    registered_on=_EARLIER,
                    domain_age_days=214,
                    source=_source("rdap"),
                )
            }
        )

        graph = builder.build("example.com", enrichment)

        subject = next(n for n in graph.nodes if n.is_subject)
        assert subject.metadata["domain_age_days"] == 214
        assert subject.metadata["registered_on"] == _EARLIER.isoformat()

    def test_subject_node_has_no_domain_age_metadata_when_rdap_unavailable(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))

        graph = builder.build("example.com", _empty_enrichment("example.com"))

        subject = next(n for n in graph.nodes if n.is_subject)
        assert "domain_age_days" not in subject.metadata
        assert "registered_on" not in subject.metadata

    def test_missing_enrichment_produces_a_bare_graph(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        graph = builder.build("example.com", _empty_enrichment("example.com"))

        assert len(graph.nodes) == 1
        assert len(graph.edges) == 0

    def test_subject_node_id_is_deterministic_from_hostname_alone(self) -> None:
        assert subject_node_id("EXAMPLE.COM.") == subject_node_id("example.com")
        assert subject_node_id("example.com") == "domain:example.com"

    def test_dns_result_adds_ip_node_and_resolves_to_edge(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "dns": DnsLookupResult(
                    hostname="example.com",
                    records=[DnsRecord(type="A", value="1.2.3.4", ttl=300)],
                    source=_source("dns_resolver"),
                )
            }
        )

        graph = builder.build("example.com", enrichment)

        ip_nodes = [n for n in graph.nodes if n.type == NodeType.IP]
        assert len(ip_nodes) == 1
        assert ip_nodes[0].id == ip_node_id("1.2.3.4")
        assert ip_nodes[0].label == "1.2.3.4"
        assert ip_nodes[0].first_seen == _NOW
        assert ip_nodes[0].last_seen is None
        assert any(
            e.type == EdgeType.RESOLVES_TO and e.source == subject_node_id("example.com")
            for e in graph.edges
        )

    def test_multiple_a_records_produce_multiple_ip_nodes(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "dns": DnsLookupResult(
                    hostname="example.com",
                    records=[
                        DnsRecord(type="A", value="1.2.3.4", ttl=300),
                        DnsRecord(type="A", value="5.6.7.8", ttl=300),
                    ],
                    source=_source("dns_resolver"),
                )
            }
        )

        graph = builder.build("example.com", enrichment)

        ip_labels = {n.label for n in graph.nodes if n.type == NodeType.IP}
        assert ip_labels == {"1.2.3.4", "5.6.7.8"}
        assert sum(1 for e in graph.edges if e.type == EdgeType.RESOLVES_TO) == 2

    def test_ip_address_textual_variants_canonicalize_to_one_node(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "dns": DnsLookupResult(
                    hostname="example.com",
                    records=[
                        DnsRecord(
                            type="AAAA", value="2606:4700:0010:0000:0000:0000:6814:179a", ttl=300
                        ),
                        DnsRecord(type="AAAA", value="2606:4700:10::6814:179a", ttl=300),
                    ],
                    source=_source("dns_resolver"),
                )
            }
        )

        graph = builder.build("example.com", enrichment)

        ip_nodes = [n for n in graph.nodes if n.type == NodeType.IP]
        assert len(ip_nodes) == 1

    def test_asn_attaches_only_to_the_ip_it_was_actually_looked_up_for(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "dns": DnsLookupResult(
                    hostname="example.com",
                    records=[
                        DnsRecord(type="A", value="1.2.3.4", ttl=300),
                        DnsRecord(type="A", value="5.6.7.8", ttl=300),
                    ],
                    source=_source("dns_resolver"),
                ),
                "asn_coverage": AsnCoverage.of(AsnResult(
                    ip_address="5.6.7.8",
                    asn="AS123",
                    organization="Example Org",
                    source=_source("team_cymru"),
                )),
            }
        )

        graph = builder.build("example.com", enrichment)

        announced_by_edges = [e for e in graph.edges if e.type == EdgeType.ANNOUNCED_BY]
        assert len(announced_by_edges) == 1
        assert announced_by_edges[0].source == ip_node_id("5.6.7.8")

    def test_no_asn_node_for_an_address_the_investigation_never_observed(self) -> None:
        """An ASN is only ever evidence *about a specific address*.

        This previously created the ASN node anyway and simply left it without
        an `ANNOUNCED_BY` edge — a network floating in the graph with no
        observed relationship to any IP the investigation saw, which is an
        assertion about nothing. The state is also unreachable through the real
        pipeline: `EnrichmentService` only ever calls the ASN provider with an
        address DNS returned, so an ASN result naming some other address means
        the data is inconsistent — exactly when the graph should decline to
        assert rather than assert something unanchored.
        """
        builder = GraphBuilder(clock=FixedClock(_NOW))
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "asn_coverage": AsnCoverage.of(AsnResult(
                    ip_address="1.2.3.4",
                    asn="AS123",
                    organization="Example Org",
                    source=_source("team_cymru"),
                ))
            }
        )

        graph = builder.build("example.com", enrichment)

        assert not any(n.type == NodeType.ASN for n in graph.nodes)
        assert not any(e.type == EdgeType.ANNOUNCED_BY for e in graph.edges)

    def test_asn_node_id_is_canonical_regardless_of_input_formatting(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        # The address has to be one DNS actually returned, or there is no IP
        # node for the ASN to attach to and no ASN node is built at all.
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "dns": DnsLookupResult(
                    hostname="example.com",
                    records=[DnsRecord(type="A", value="1.2.3.4", ttl=300)],
                    source=_source("dnspython"),
                ),
                "asn_coverage": AsnCoverage.of(AsnResult(
                    ip_address="1.2.3.4",
                    asn="as 0123",
                    organization="Example Org",
                    source=_source("team_cymru"),
                )),
            }
        )

        graph = builder.build("example.com", enrichment)

        asn_node = next(n for n in graph.nodes if n.type == NodeType.ASN)
        assert asn_node.id == asn_node_id("AS123")

    def test_registrar_prefers_iana_registrar_id_over_name(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "rdap": RdapResult(
                    hostname="example.com",
                    registrar="Example Registrar, LLC",
                    registered_on=_NOW,
                    domain_age_days=100,
                    registrar_id="376",
                    source=_source("rdap"),
                )
            }
        )

        graph = builder.build("example.com", enrichment)

        registrar_node = next(n for n in graph.nodes if n.type == NodeType.REGISTRAR)
        assert registrar_node.id == registrar_node_id(
            name="Example Registrar, LLC", registrar_id="376"
        )
        assert registrar_node.id == "registrar:iana-376"

    def test_nameserver_hostnames_are_canonicalized_and_deduplicated(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "dns": DnsLookupResult(
                    hostname="example.com",
                    records=[
                        DnsRecord(type="NS", value="NS1.EXAMPLE.COM.", ttl=3600),
                        DnsRecord(type="NS", value="ns1.example.com", ttl=3600),
                        DnsRecord(type="NS", value="ns2.example.com", ttl=3600),
                    ],
                    source=_source("dns_resolver"),
                )
            }
        )

        graph = builder.build("example.com", enrichment)

        ns_nodes = [n for n in graph.nodes if n.type == NodeType.NAMESERVER]
        assert {n.id for n in ns_nodes} == {
            nameserver_node_id("ns1.example.com"),
            nameserver_node_id("ns2.example.com"),
        }

    def test_nameservers_fall_back_to_rdap_when_dns_has_none(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "rdap": RdapResult(
                    hostname="example.com",
                    registrar=None,
                    registered_on=None,
                    domain_age_days=None,
                    nameservers=["ns1.example.com"],
                    source=_source("rdap"),
                )
            }
        )

        graph = builder.build("example.com", enrichment)

        assert any(n.type == NodeType.NAMESERVER for n in graph.nodes)
        assert any(e.type == EdgeType.DELEGATED_TO for e in graph.edges)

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
                    hostname="example.com",
                    certificate=certificate,
                    related_domains=[],
                    source=_source("crt_sh"),
                )
            }
        )

        graph = builder.build("example.com", enrichment)

        cert_node = next(n for n in graph.nodes if n.type == NodeType.TLS_CERTIFICATE)
        assert cert_node.severity == SignalSeverity.HIGH_RISK
        assert cert_node.metadata["is_self_signed"] is True

    def test_certificate_node_id_prefers_ct_certificate_id(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        certificate = CertificateInfo(
            issuer="Let's Encrypt",
            subject="example.com",
            valid_from=_NOW,
            valid_to=_NOW,
            serial_number="ABC123",
            is_self_signed=False,
            days_until_expiry=74,
        )
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "certificate_transparency": CertificateTransparencyResult(
                    hostname="example.com",
                    certificate=certificate,
                    related_domains=[],
                    certificate_id="99887766",
                    source=_source("crt_sh"),
                )
            }
        )

        graph = builder.build("example.com", enrichment)

        cert_node = next(n for n in graph.nodes if n.type == NodeType.TLS_CERTIFICATE)
        assert cert_node.id == certificate_node_id(
            certificate_id="99887766", issuer="Let's Encrypt", serial_number="ABC123"
        )
        assert cert_node.id == "certificate:ctid-99887766"

    def test_certificate_timestamps_distinguish_observed_from_retrieved(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        certificate = CertificateInfo(
            issuer="CA",
            subject="example.com",
            valid_from=_EARLIER,
            valid_to=_NOW,
            serial_number="ABC123",
            is_self_signed=False,
            days_until_expiry=1,
        )
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "certificate_transparency": CertificateTransparencyResult(
                    hostname="example.com",
                    certificate=certificate,
                    related_domains=[],
                    observed_at=_EARLIER,
                    source=_source("crt_sh", retrieved_at=_NOW),
                )
            }
        )

        graph = builder.build("example.com", enrichment)

        cert_node = next(n for n in graph.nodes if n.type == NodeType.TLS_CERTIFICATE)
        assert cert_node.first_seen == _EARLIER
        assert cert_node.last_seen == _NOW

    def test_single_observation_nodes_leave_last_seen_unset(self) -> None:
        """No fabricated `last_seen` for entities we've only ever observed once."""
        builder = GraphBuilder(clock=FixedClock(_NOW))
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "dns": DnsLookupResult(
                    hostname="example.com",
                    records=[DnsRecord(type="A", value="1.2.3.4", ttl=300)],
                    source=_source("dns_resolver"),
                )
            }
        )

        graph = builder.build("example.com", enrichment)

        ip_node = next(n for n in graph.nodes if n.type == NodeType.IP)
        assert ip_node.last_seen is None

    def test_related_domains_become_shares_san_and_structurally_identical_to_edges(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        certificate = CertificateInfo(
            issuer="CA",
            subject="evil-example.xyz",
            valid_from=_NOW,
            valid_to=_NOW,
            serial_number="ABC123",
            is_self_signed=False,
            days_until_expiry=74,
        )
        enrichment = _empty_enrichment("evil-example.xyz").model_copy(
            update={
                "certificate_transparency": CertificateTransparencyResult(
                    hostname="evil-example.xyz",
                    certificate=certificate,
                    related_domains=["evil-example-secure.xyz", "evil-example-verify.xyz"],
                    san_names=[
                        "evil-example.xyz",
                        "evil-example-secure.xyz",
                        "evil-example-verify.xyz",
                    ],
                    source=_source("crt_sh"),
                )
            }
        )

        graph = builder.build("evil-example.xyz", enrichment)

        cert_node = next(n for n in graph.nodes if n.type == NodeType.TLS_CERTIFICATE)
        shares_san_edges = [e for e in graph.edges if e.type == EdgeType.SHARES_SAN]
        assert len(shares_san_edges) == 2
        assert all(e.source == cert_node.id for e in shares_san_edges)

        sibling_edges = [e for e in graph.edges if e.type == EdgeType.STRUCTURALLY_IDENTICAL_TO]
        assert len(sibling_edges) == 2
        sibling_nodes = [n for n in graph.nodes if not n.is_subject and n.type == NodeType.DOMAIN]
        assert {n.label for n in sibling_nodes} == {
            "evil-example-secure.xyz",
            "evil-example-verify.xyz",
        }
        # No severity. Appearing in a SAN list says nothing about a domain —
        # legitimate multi-domain certificates produce exactly this shape, and
        # marking these SUSPICIOUS drove wikipedia.org, google.com, amazon.com
        # and microsoft.com to a `suspicious` verdict on that basis alone.
        assert all(n.severity is None for n in sibling_nodes)
        # ...while the relationships themselves are still recorded.
        assert len(sibling_edges) == 2

    def test_wildcard_sans_do_not_become_literal_domain_nodes(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        certificate = CertificateInfo(
            issuer="CA",
            subject="example.com",
            valid_from=_NOW,
            valid_to=_NOW,
            serial_number="ABC123",
            is_self_signed=False,
            days_until_expiry=74,
        )
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "certificate_transparency": CertificateTransparencyResult(
                    hostname="example.com",
                    certificate=certificate,
                    related_domains=[],
                    san_names=["example.com", "*.example.com", "*.staging.example.com"],
                    source=_source("crt_sh"),
                )
            }
        )

        graph = builder.build("example.com", enrichment)

        domain_labels = {n.label for n in graph.nodes if n.type == NodeType.DOMAIN}
        assert "*.example.com" not in domain_labels
        assert "*.staging.example.com" not in domain_labels
        assert not any(e.type == EdgeType.SHARES_SAN for e in graph.edges)

        cert_node = next(n for n in graph.nodes if n.type == NodeType.TLS_CERTIFICATE)
        assert set(cert_node.metadata.get("wildcard_sans", [])) == {
            "*.example.com",
            "*.staging.example.com",
        }

    def test_san_matching_the_target_domain_itself_is_not_a_sibling(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        certificate = CertificateInfo(
            issuer="CA",
            subject="example.com",
            valid_from=_NOW,
            valid_to=_NOW,
            serial_number="ABC123",
            is_self_signed=False,
            days_until_expiry=74,
        )
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "certificate_transparency": CertificateTransparencyResult(
                    hostname="example.com",
                    certificate=certificate,
                    related_domains=[],
                    san_names=["example.com", "www.example.com"],
                    source=_source("crt_sh"),
                )
            }
        )

        graph = builder.build("example.com", enrichment)

        sibling_nodes = [n for n in graph.nodes if n.type == NodeType.DOMAIN and not n.is_subject]
        assert sibling_nodes == []

    def test_duplicate_sans_do_not_duplicate_sibling_nodes_or_edges(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        certificate = CertificateInfo(
            issuer="CA",
            subject="example.com",
            valid_from=_NOW,
            valid_to=_NOW,
            serial_number="ABC123",
            is_self_signed=False,
            days_until_expiry=74,
        )
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "certificate_transparency": CertificateTransparencyResult(
                    hostname="example.com",
                    certificate=certificate,
                    related_domains=[],
                    san_names=[
                        "example.com",
                        "sibling.example.com",
                        "SIBLING.EXAMPLE.COM",
                        "sibling.example.com.",
                    ],
                    source=_source("crt_sh"),
                )
            }
        )

        graph = builder.build("example.com", enrichment)

        sibling_nodes = [n for n in graph.nodes if n.type == NodeType.DOMAIN and not n.is_subject]
        assert len(sibling_nodes) == 1
        assert sum(1 for e in graph.edges if e.type == EdgeType.SHARES_SAN) == 1

    def test_san_relationships_do_not_create_a_direct_domain_edge_type_not_in_the_model(
        self,
    ) -> None:
        """The graph never invents an edge type — sibling relationships only
        ever use SHARES_SAN (raw evidence) and STRUCTURALLY_IDENTICAL_TO
        (the derived inference already part of the committed graph model)."""
        builder = GraphBuilder(clock=FixedClock(_NOW))
        certificate = CertificateInfo(
            issuer="CA",
            subject="a.example",
            valid_from=_NOW,
            valid_to=_NOW,
            serial_number="ABC123",
            is_self_signed=False,
            days_until_expiry=74,
        )
        enrichment = _empty_enrichment("a.example").model_copy(
            update={
                "certificate_transparency": CertificateTransparencyResult(
                    hostname="a.example",
                    certificate=certificate,
                    related_domains=[],
                    san_names=["a.example", "b.example"],
                    source=_source("crt_sh"),
                )
            }
        )

        graph = builder.build("a.example", enrichment)

        assert {e.type for e in graph.edges} <= {
            EdgeType.OBSERVED_IN_CT,
            EdgeType.SHARES_SAN,
            EdgeType.STRUCTURALLY_IDENTICAL_TO,
        }

    def test_no_certificate_node_means_no_shares_san_edges_even_with_san_data(self) -> None:
        """crt.sh can return log entries with SAN data but no parseable
        validity dates — with no certificate entity, there's nothing to
        source a SHARES_SAN edge from."""
        builder = GraphBuilder(clock=FixedClock(_NOW))
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "certificate_transparency": CertificateTransparencyResult(
                    hostname="example.com",
                    certificate=None,
                    related_domains=["sibling.example.com"],
                    san_names=["example.com", "sibling.example.com"],
                    source=_source("crt_sh"),
                )
            }
        )

        graph = builder.build("example.com", enrichment)

        assert not any(e.type == EdgeType.SHARES_SAN for e in graph.edges)
        assert not any(n.type == NodeType.DOMAIN and not n.is_subject for n in graph.nodes)

    def test_edge_ids_are_deterministic_not_random(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "dns": DnsLookupResult(
                    hostname="example.com",
                    records=[DnsRecord(type="A", value="1.2.3.4", ttl=300)],
                    source=_source("dns_resolver"),
                )
            }
        )

        first = builder.build("example.com", enrichment)
        second = builder.build("example.com", enrichment)

        first_edge_ids = sorted(e.id for e in first.edges)
        second_edge_ids = sorted(e.id for e in second.edges)
        assert first_edge_ids == second_edge_ids

    def test_node_ids_are_deterministic_across_separate_build_calls(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        enrichment = _empty_enrichment("example.com")

        first = builder.build("example.com", enrichment)
        second = builder.build("example.com", enrichment)

        assert [n.id for n in first.nodes] == [n.id for n in second.nodes]

    def test_apply_subject_severity_returns_a_new_graph_without_mutating_the_original(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        graph = builder.build("example.com", _empty_enrichment("example.com"))

        updated = builder.apply_subject_severity(graph, SignalSeverity.CRITICAL)

        subject_before = next(n for n in graph.nodes if n.is_subject)
        subject_after = next(n for n in updated.nodes if n.is_subject)
        assert subject_before.severity is None
        assert subject_after.severity == SignalSeverity.CRITICAL


class TestPartialEnrichment:
    """Part C.12 — the graph must represent exactly what's actually known,
    never fabricate a placeholder for a provider that didn't return anything."""

    def test_ct_unavailable_leaves_dns_rdap_asn_nodes_intact(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "dns": DnsLookupResult(
                    hostname="example.com",
                    records=[DnsRecord(type="A", value="1.2.3.4", ttl=300)],
                    source=_source("dns_resolver"),
                ),
                "rdap": RdapResult(
                    hostname="example.com",
                    registrar="Example Registrar",
                    registered_on=_NOW,
                    domain_age_days=100,
                    source=_source("rdap"),
                ),
                "asn_coverage": AsnCoverage.of(AsnResult(
                    ip_address="1.2.3.4",
                    asn="AS123",
                    organization="Example Org",
                    source=_source("team_cymru"),
                )),
                # certificate_transparency intentionally left None — CT unavailable
            }
        )

        graph = builder.build("example.com", enrichment)

        node_types = {n.type for n in graph.nodes}
        assert node_types == {NodeType.DOMAIN, NodeType.IP, NodeType.ASN, NodeType.REGISTRAR}
        assert not any(n.type == NodeType.TLS_CERTIFICATE for n in graph.nodes)
        assert not any(e.type == EdgeType.PRESENTS_CERT for e in graph.edges)

    def test_asn_unavailable_leaves_the_ip_node_without_an_announced_by_edge(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "dns": DnsLookupResult(
                    hostname="example.com",
                    records=[DnsRecord(type="A", value="1.2.3.4", ttl=300)],
                    source=_source("dns_resolver"),
                )
                # asn intentionally left None — ASN unavailable
            }
        )

        graph = builder.build("example.com", enrichment)

        assert any(n.type == NodeType.IP for n in graph.nodes)
        assert not any(n.type == NodeType.ASN for n in graph.nodes)
        assert not any(e.type == EdgeType.ANNOUNCED_BY for e in graph.edges)

    def test_rdap_unavailable_leaves_the_dns_derived_graph_valid(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "dns": DnsLookupResult(
                    hostname="example.com",
                    records=[
                        DnsRecord(type="A", value="1.2.3.4", ttl=300),
                        DnsRecord(type="NS", value="ns1.example.com", ttl=3600),
                    ],
                    source=_source("dns_resolver"),
                )
                # rdap intentionally left None — RDAP unavailable
            }
        )

        graph = builder.build("example.com", enrichment)

        assert any(n.type == NodeType.IP for n in graph.nodes)
        assert any(n.type == NodeType.NAMESERVER for n in graph.nodes)
        assert not any(n.type == NodeType.REGISTRAR for n in graph.nodes)
        assert not any(e.type == EdgeType.REGISTERED_WITH for e in graph.edges)

    def test_dns_unavailable_never_invents_an_ip_node(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "asn_coverage": AsnCoverage.of(AsnResult(ip_address="1.2.3.4", asn="AS123", organization="Example Org"))
                # dns intentionally left None — DNS unavailable, even though ASN carries an IP string
            }
        )

        graph = builder.build("example.com", enrichment)

        assert not any(n.type == NodeType.IP for n in graph.nodes)
        assert not any(e.type == EdgeType.RESOLVES_TO for e in graph.edges)
        # ...and no ASN node either. It used to be built here on the grounds
        # that the ASN provider independently evidenced it, but with no IP node
        # to attach to it asserted a hosting network for a target whose
        # addresses this investigation never observed. See
        # `test_no_asn_node_for_an_address_the_investigation_never_observed`.
        assert not any(n.type == NodeType.ASN for n in graph.nodes)

    def test_every_provider_unavailable_still_returns_a_valid_single_node_graph(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))

        graph = builder.build("example.com", _empty_enrichment("example.com"))

        assert len(graph.nodes) == 1
        assert graph.nodes[0].is_subject is True
        assert graph.edges == []


class TestEvidenceProvenance:
    """§3/§4 of the relationship-provenance milestone: every node/edge that
    can be attributed to a provider must expose it, and OBSERVED relationships
    must be distinguishable from DERIVED ones."""

    def test_subject_node_is_attributed_to_target_not_a_provider(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        graph = builder.build("example.com", _empty_enrichment("example.com"))

        subject = next(n for n in graph.nodes if n.is_subject)
        assert subject.evidence_source == "target"

    def test_ip_node_and_resolves_to_edge_are_attributed_to_dns(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "dns": DnsLookupResult(
                    hostname="example.com",
                    records=[DnsRecord(type="A", value="1.2.3.4", ttl=300)],
                    source=_source("dns_resolver"),
                )
            }
        )

        graph = builder.build("example.com", enrichment)

        ip_node = next(n for n in graph.nodes if n.type == NodeType.IP)
        resolves_edge = next(e for e in graph.edges if e.type == EdgeType.RESOLVES_TO)
        assert ip_node.evidence_source == "dns"
        assert resolves_edge.evidence_source == "dns"

    def test_asn_node_and_announced_by_edge_are_attributed_to_asn(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "dns": DnsLookupResult(
                    hostname="example.com",
                    records=[DnsRecord(type="A", value="1.2.3.4", ttl=300)],
                    source=_source("dns_resolver"),
                ),
                "asn_coverage": AsnCoverage.of(AsnResult(
                    ip_address="1.2.3.4",
                    asn="AS123",
                    organization="Example Org",
                    source=_source("team_cymru"),
                )),
            }
        )

        graph = builder.build("example.com", enrichment)

        asn_node = next(n for n in graph.nodes if n.type == NodeType.ASN)
        announced_edge = next(e for e in graph.edges if e.type == EdgeType.ANNOUNCED_BY)
        assert asn_node.evidence_source == "asn"
        assert announced_edge.evidence_source == "asn"

    def test_registrar_node_and_registered_with_edge_are_attributed_to_rdap(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        enrichment = _empty_enrichment("example.com").model_copy(
            update={
                "rdap": RdapResult(
                    hostname="example.com",
                    registrar="Example Registrar",
                    registered_on=None,
                    domain_age_days=None,
                    source=_source("rdap"),
                )
            }
        )

        graph = builder.build("example.com", enrichment)

        registrar_node = next(n for n in graph.nodes if n.type == NodeType.REGISTRAR)
        registered_edge = next(e for e in graph.edges if e.type == EdgeType.REGISTERED_WITH)
        assert registrar_node.evidence_source == "rdap"
        assert registered_edge.evidence_source == "rdap"

    def test_nameserver_source_reflects_which_provider_actually_supplied_it(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))

        from_dns = _empty_enrichment("example.com").model_copy(
            update={
                "dns": DnsLookupResult(
                    hostname="example.com",
                    records=[DnsRecord(type="NS", value="ns1.example.com", ttl=300)],
                    source=_source("dns_resolver"),
                )
            }
        )
        from_rdap = _empty_enrichment("example.com").model_copy(
            update={
                "rdap": RdapResult(
                    hostname="example.com",
                    registrar=None,
                    registered_on=None,
                    domain_age_days=None,
                    nameservers=["ns1.example.com"],
                    source=_source("rdap"),
                )
            }
        )

        dns_graph = builder.build("example.com", from_dns)
        rdap_graph = builder.build("example.com", from_rdap)

        assert (
            next(n for n in dns_graph.nodes if n.type == NodeType.NAMESERVER).evidence_source
            == "dns"
        )
        assert (
            next(n for n in rdap_graph.nodes if n.type == NodeType.NAMESERVER).evidence_source
            == "rdap"
        )

    def test_certificate_and_shares_san_are_attributed_to_certificate_transparency(self) -> None:
        builder = GraphBuilder(clock=FixedClock(_NOW))
        certificate = CertificateInfo(
            issuer="CA",
            subject="evil-example.xyz",
            valid_from=_NOW,
            valid_to=_NOW,
            serial_number="ABC123",
            is_self_signed=False,
            days_until_expiry=74,
        )
        enrichment = _empty_enrichment("evil-example.xyz").model_copy(
            update={
                "certificate_transparency": CertificateTransparencyResult(
                    hostname="evil-example.xyz",
                    certificate=certificate,
                    related_domains=["evil-example-secure.xyz"],
                    san_names=["evil-example.xyz", "evil-example-secure.xyz"],
                    source=_source("crt_sh"),
                )
            }
        )

        graph = builder.build("evil-example.xyz", enrichment)

        cert_node = next(n for n in graph.nodes if n.type == NodeType.TLS_CERTIFICATE)
        # OBSERVED_IN_CT, never PRESENTS_CERT: this enrichment carries a CT
        # entry and no live handshake, so nothing here observed the domain
        # actually *serving* anything.
        assert not any(e.type == EdgeType.PRESENTS_CERT for e in graph.edges)
        presents_edge = next(e for e in graph.edges if e.type == EdgeType.OBSERVED_IN_CT)
        shares_san_edge = next(e for e in graph.edges if e.type == EdgeType.SHARES_SAN)
        assert cert_node.evidence_source == "certificate_transparency"
        assert presents_edge.evidence_source == "certificate_transparency"
        assert shares_san_edge.evidence_source == "certificate_transparency"

    def test_structurally_identical_to_is_derived_not_observed(self) -> None:
        """The one place OBSERVED vs DERIVED is most concrete: no provider
        reports "these two domains are the same operator" directly — it's
        computed by comparing two separately-observed SHARES_SAN facts."""
        builder = GraphBuilder(clock=FixedClock(_NOW))
        certificate = CertificateInfo(
            issuer="CA",
            subject="evil-example.xyz",
            valid_from=_NOW,
            valid_to=_NOW,
            serial_number="ABC123",
            is_self_signed=False,
            days_until_expiry=74,
        )
        enrichment = _empty_enrichment("evil-example.xyz").model_copy(
            update={
                "certificate_transparency": CertificateTransparencyResult(
                    hostname="evil-example.xyz",
                    certificate=certificate,
                    related_domains=["evil-example-secure.xyz"],
                    san_names=["evil-example.xyz", "evil-example-secure.xyz"],
                    source=_source("crt_sh"),
                )
            }
        )

        graph = builder.build("evil-example.xyz", enrichment)

        sibling_edge = next(e for e in graph.edges if e.type == EdgeType.STRUCTURALLY_IDENTICAL_TO)
        assert sibling_edge.evidence_source == "derived-from-observation"
        assert sibling_edge.provenance.status.value == "derived"
        assert sibling_edge.provenance.provider is None
        assert sibling_edge.evidence_source != "certificate_transparency"

    def test_absent_evidence_never_fabricates_a_source(self) -> None:
        """A node/edge this builder never constructs simply doesn't exist —
        there is no path where evidence_source is invented for a relationship
        with no backing provider."""
        builder = GraphBuilder(clock=FixedClock(_NOW))
        graph = builder.build("example.com", _empty_enrichment("example.com"))

        assert len(graph.nodes) == 1
        assert graph.edges == []
