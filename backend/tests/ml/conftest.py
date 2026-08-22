from __future__ import annotations

from datetime import UTC, datetime

import pytest

from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.models import InfrastructureEdge, InfrastructureGraph, InfrastructureNode
from tests.conftest import TEST_PROVENANCE

REFERENCE_TIME = datetime(2026, 1, 1, tzinfo=UTC)
EARLIER = datetime(2025, 6, 1, tzinfo=UTC)
FUTURE = datetime(2026, 6, 1, tzinfo=UTC)


def make_domain_node(hostname: str, *, is_subject: bool = False, first_seen: datetime = REFERENCE_TIME, **metadata: object) -> InfrastructureNode:
    return InfrastructureNode(provenance=TEST_PROVENANCE, 
        id=f"domain:{hostname}",
        type=NodeType.DOMAIN,
        label=hostname,
        is_subject=is_subject,
        first_seen=first_seen,
        metadata={"canonical_domain": hostname, **metadata},
    )


def make_ip_node(address: str, *, first_seen: datetime = REFERENCE_TIME) -> InfrastructureNode:
    return InfrastructureNode(provenance=TEST_PROVENANCE, 
        id=f"ip:{address}",
        type=NodeType.IP,
        label=address,
        first_seen=first_seen,
        metadata={"address": address},
    )


def make_asn_node(asn: str, *, organization: str = "Example Org", first_seen: datetime = REFERENCE_TIME) -> InfrastructureNode:
    return InfrastructureNode(provenance=TEST_PROVENANCE, 
        id=f"asn:{asn}",
        type=NodeType.ASN,
        label=asn,
        first_seen=first_seen,
        metadata={"asn": asn, "organization": organization},
    )


def make_edge(
    source: str, target: str, edge_type: EdgeType, *, edge_id: str | None = None, first_seen: datetime = REFERENCE_TIME
) -> InfrastructureEdge:
    return InfrastructureEdge(provenance=TEST_PROVENANCE, 
        id=edge_id or f"edge:{source}->{target}:{edge_type.value}",
        source=source,
        target=target,
        type=edge_type,
        first_seen=first_seen,
    )


@pytest.fixture
def simple_graph() -> InfrastructureGraph:
    """domain -> ip -> asn, three nodes, two edges."""
    return InfrastructureGraph(
        nodes=[
            make_domain_node("example.com", is_subject=True),
            make_ip_node("1.2.3.4"),
            make_asn_node("AS123"),
        ],
        edges=[
            make_edge("domain:example.com", "ip:1.2.3.4", EdgeType.RESOLVES_TO),
            make_edge("ip:1.2.3.4", "asn:AS123", EdgeType.ANNOUNCED_BY),
        ],
    )


@pytest.fixture
def isolated_graph() -> InfrastructureGraph:
    """A subject domain with zero neighbours."""
    return InfrastructureGraph(nodes=[make_domain_node("lonely.example", is_subject=True)], edges=[])
