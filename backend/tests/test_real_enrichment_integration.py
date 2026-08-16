"""End-to-end: normalize -> real providers (mocked at the DNS/HTTP boundary
only) -> EnrichmentService -> GraphBuilder.

Exercises the exact seam the orchestrator relies on: `GraphBuilder` never
calls a provider itself, it only ever reads an `EnrichmentResult` — see
`services/graph/builder.py`. Everything below the DNS/HTTP boundary here is
the real provider code (`RealDnsProvider`, `RealRdapProvider`,
`RealCertificateTransparencyProvider`, `RealAsnProvider`); everything at or
below that boundary is a deterministic fake, so this suite never touches a
real network.
"""

from __future__ import annotations

from datetime import UTC, datetime

import dns.resolver
import httpx

from domain.infrastructure.enums import EdgeType, NodeType
from providers.asn.client import RealAsnProvider
from providers.ct.crt_sh import RealCertificateTransparencyProvider
from providers.dns.resolver import RealDnsProvider, ResolvedRecordSet
from providers.rdap.client import RealRdapProvider
from services.enrichment.service import EnrichmentService
from services.graph.builder import GraphBuilder, subject_node_id
from services.investigation.url_normalization import normalize_url
from utils.clock import FixedClock

_NOW = datetime(2026, 1, 1, tzinfo=UTC)

_BOOTSTRAP_BODY = {"services": [[["com"], ["https://rdap.example-registry.test/"]]]}

_RDAP_BODY = {
    "status": ["client transfer prohibited"],
    "entities": [
        {
            "roles": ["registrar"],
            "vcardArray": ["vcard", [["fn", {}, "text", "Real Registrar, LLC"]]],
        }
    ],
    "events": [
        {"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"},
    ],
    "nameservers": [{"ldhName": "NS1.EXAMPLE.COM."}, {"ldhName": "NS2.EXAMPLE.COM."}],
}

_CRT_SH_ENTRIES = [
    {
        "id": 999,
        "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
        "common_name": "example.com",
        "name_value": "example.com\nexample-secure-login.com",
        "entry_timestamp": "2025-06-01T00:00:00",
        "not_before": "2025-06-01T00:00:00",
        "not_after": "2026-09-01T00:00:00",
        "serial_number": "DEADBEEF",
    }
]


def _dns_resolve_fn(responses: dict[str, ResolvedRecordSet]):
    async def resolve(qname: str, rdtype: str) -> ResolvedRecordSet:
        if rdtype in responses:
            return responses[rdtype]
        raise dns.resolver.NoAnswer()

    return resolve


def _cymru_lookup_txt():
    async def lookup_txt(qname: str) -> tuple[str, ...]:
        if "origin.asn.cymru.com" in qname:
            return ("64500 | 93.184.216.0/24 | US | arin | 2015-01-01",)
        return ("64500 | US | arin | 2015-01-01 | EXAMPLE-NET - Example Hosting, US",)

    return lookup_txt


def _rdap_transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if "dns.json" in str(request.url):
            return httpx.Response(200, json=_BOOTSTRAP_BODY)
        return httpx.Response(200, json=_RDAP_BODY)

    return httpx.MockTransport(handler)


def _crt_sh_transport() -> httpx.MockTransport:
    return httpx.MockTransport(lambda request: httpx.Response(200, json=_CRT_SH_ENTRIES))


def _build_real_enrichment_service() -> EnrichmentService:
    dns_provider = RealDnsProvider(
        clock=FixedClock(_NOW),
        resolve_fn=_dns_resolve_fn(
            {
                "A": ResolvedRecordSet(ttl=300, values=("93.184.216.34",)),
                "NS": ResolvedRecordSet(ttl=3600, values=("ns1.example.com", "ns2.example.com")),
            }
        ),
    )
    rdap_provider = RealRdapProvider(
        http_client=httpx.AsyncClient(transport=_rdap_transport()),
        bootstrap_url="https://dns.json",
        clock=FixedClock(_NOW),
    )
    ct_provider = RealCertificateTransparencyProvider(
        http_client=httpx.AsyncClient(transport=_crt_sh_transport()), clock=FixedClock(_NOW)
    )
    asn_provider = RealAsnProvider(clock=FixedClock(_NOW), lookup_txt=_cymru_lookup_txt())

    return EnrichmentService(
        dns_provider=dns_provider,
        rdap_provider=rdap_provider,
        certificate_provider=ct_provider,
        asn_provider=asn_provider,
    )


class TestRealEnrichmentIntegration:
    async def test_enrichment_gathers_all_four_providers_with_real_dependency_order(self) -> None:
        service = _build_real_enrichment_service()

        result = await service.enrich("example.com")

        assert result.dns is not None and result.dns.ip_addresses == ["93.184.216.34"]
        assert result.rdap is not None and result.rdap.registrar == "Real Registrar, LLC"
        assert result.certificate_transparency is not None
        assert result.certificate_transparency.certificate is not None
        # ASN depends on the IP DNS resolved, and resolves correctly here.
        assert result.asn is not None
        assert result.asn.asn == "AS64500"
        assert result.asn.ip_address == "93.184.216.34"

    async def test_normalize_to_graph_builds_the_expected_node_and_edge_types(self) -> None:
        normalized = normalize_url("https://example.com/login")
        service = _build_real_enrichment_service()

        enrichment = await service.enrich(normalized.hostname)
        graph = GraphBuilder(clock=FixedClock(_NOW)).build(normalized.hostname, enrichment)

        node_types = {node.type for node in graph.nodes}
        assert node_types == {
            NodeType.DOMAIN,
            NodeType.IP,
            NodeType.ASN,
            NodeType.REGISTRAR,
            NodeType.NAMESERVER,
            NodeType.TLS_CERTIFICATE,
        }

        edge_types = {edge.type for edge in graph.edges}
        assert edge_types == {
            EdgeType.RESOLVES_TO,
            EdgeType.ANNOUNCED_BY,
            EdgeType.REGISTERED_WITH,
            EdgeType.DELEGATED_TO,
            EdgeType.PRESENTS_CERT,
            EdgeType.SHARES_SAN,
            EdgeType.STRUCTURALLY_IDENTICAL_TO,
        }

        subject_id = subject_node_id(normalized.hostname)

        # Domain -> resolves-to -> IP -> announced-by -> ASN
        domain_to_ip = next(e for e in graph.edges if e.type == EdgeType.RESOLVES_TO)
        assert domain_to_ip.source == subject_id
        ip_node_id = domain_to_ip.target
        ip_to_asn = next(e for e in graph.edges if e.type == EdgeType.ANNOUNCED_BY)
        assert ip_to_asn.source == ip_node_id

        # Domain -> registered-with -> Registrar, Domain -> delegated-to -> Nameserver
        assert any(e.type == EdgeType.REGISTERED_WITH and e.source == subject_id for e in graph.edges)
        assert any(e.type == EdgeType.DELEGATED_TO and e.source == subject_id for e in graph.edges)

        # Domain -> presents-cert -> Certificate -> shares-SAN -> sibling domain,
        # and the same sibling shows up via the derived structurally-identical-to edge too.
        assert any(e.type == EdgeType.PRESENTS_CERT and e.source == subject_id for e in graph.edges)
        cert_node = next(n for n in graph.nodes if n.type == NodeType.TLS_CERTIFICATE)
        shares_san_edge = next(e for e in graph.edges if e.type == EdgeType.SHARES_SAN)
        assert shares_san_edge.source == cert_node.id
        sibling_nodes = [n for n in graph.nodes if n.label == "example-secure-login.com"]
        assert len(sibling_nodes) == 1
        assert any(
            e.type == EdgeType.STRUCTURALLY_IDENTICAL_TO and e.target == sibling_nodes[0].id for e in graph.edges
        )
