"""Builds a typed `InfrastructureGraph` from enrichment results.

Deliberately has no knowledge of mock data generation — it only reads the
`EnrichmentResult` it's given and turns whatever is actually present into
nodes and edges. Missing enrichment (a failed DNS lookup, no certificate on
file, ...) simply means fewer nodes, never a fabricated placeholder.
"""

from __future__ import annotations

from datetime import datetime

from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.models import InfrastructureEdge, InfrastructureGraph, InfrastructureNode
from domain.investigation.enums import SignalSeverity
from services.enrichment.models import EnrichmentResult
from utils.clock import Clock, SystemClock
from utils.ids import new_signal_id

SUBJECT_NODE_ID = "domain"
_IP_NODE_ID = "ip"
_ASN_NODE_ID = "asn"
_REGISTRAR_NODE_ID = "registrar"
_NAMESERVER_NODE_ID = "nameserver"
_CERTIFICATE_NODE_ID = "certificate"


class GraphBuilder:
    def __init__(self, clock: Clock | None = None) -> None:
        self._clock = clock or SystemClock()

    def build(self, hostname: str, enrichment: EnrichmentResult) -> InfrastructureGraph:
        now = self._clock.now()
        nodes: list[InfrastructureNode] = [
            InfrastructureNode(
                id=SUBJECT_NODE_ID,
                type=NodeType.DOMAIN,
                label=hostname,
                metadata={"description": "Domain"},
                is_subject=True,
                first_seen=now,
                last_seen=now,
            )
        ]
        edges: list[InfrastructureEdge] = []

        ip_address = enrichment.dns.ip_addresses[0] if enrichment.dns and enrichment.dns.ip_addresses else None
        if ip_address:
            nodes.append(
                InfrastructureNode(
                    id=_IP_NODE_ID,
                    type=NodeType.IP,
                    label=ip_address,
                    metadata={"description": "Hosting IP"},
                    first_seen=now,
                    last_seen=now,
                )
            )
            edges.append(self._edge(SUBJECT_NODE_ID, _IP_NODE_ID, EdgeType.RESOLVES_TO, "resolves to", now))

        if enrichment.asn:
            nodes.append(
                InfrastructureNode(
                    id=_ASN_NODE_ID,
                    type=NodeType.ASN,
                    label=enrichment.asn.asn,
                    metadata={"description": enrichment.asn.organization},
                    first_seen=now,
                    last_seen=now,
                )
            )
            if ip_address:
                edges.append(self._edge(_IP_NODE_ID, _ASN_NODE_ID, EdgeType.ANNOUNCED_BY, "announced by", now))

        if enrichment.rdap and enrichment.rdap.registrar:
            nodes.append(
                InfrastructureNode(
                    id=_REGISTRAR_NODE_ID,
                    type=NodeType.REGISTRAR,
                    label=enrichment.rdap.registrar,
                    metadata={"description": "Registrar"},
                    first_seen=now,
                    last_seen=now,
                )
            )
            edges.append(
                self._edge(SUBJECT_NODE_ID, _REGISTRAR_NODE_ID, EdgeType.REGISTERED_WITH, "registered with", now)
            )

        if enrichment.dns and enrichment.dns.nameservers:
            primary_nameserver = enrichment.dns.nameservers[0]
            nodes.append(
                InfrastructureNode(
                    id=_NAMESERVER_NODE_ID,
                    type=NodeType.NAMESERVER,
                    label=primary_nameserver,
                    metadata={"description": "Nameserver"},
                    first_seen=now,
                    last_seen=now,
                )
            )
            edges.append(
                self._edge(SUBJECT_NODE_ID, _NAMESERVER_NODE_ID, EdgeType.DELEGATED_TO, "delegated to", now)
            )

        ct = enrichment.certificate_transparency
        if ct and ct.certificate:
            nodes.append(
                InfrastructureNode(
                    id=_CERTIFICATE_NODE_ID,
                    type=NodeType.TLS_CERTIFICATE,
                    label=ct.certificate.issuer,
                    metadata={"description": "TLS Certificate"},
                    severity=SignalSeverity.HIGH_RISK if ct.certificate.is_self_signed else SignalSeverity.INFO,
                    first_seen=now,
                    last_seen=now,
                )
            )
            edges.append(
                self._edge(SUBJECT_NODE_ID, _CERTIFICATE_NODE_ID, EdgeType.PRESENTS_CERT, "presents cert", now)
            )

        if ct:
            for index, related_domain in enumerate(ct.related_domains):
                sibling_id = f"sibling_{index}"
                nodes.append(
                    InfrastructureNode(
                        id=sibling_id,
                        type=NodeType.DOMAIN,
                        label=related_domain,
                        severity=SignalSeverity.SUSPICIOUS,
                        first_seen=now,
                        last_seen=now,
                    )
                )
                edges.append(
                    self._edge(
                        SUBJECT_NODE_ID,
                        sibling_id,
                        EdgeType.STRUCTURALLY_IDENTICAL_TO,
                        "structurally identical to",
                        now,
                    )
                )

        return InfrastructureGraph(nodes=nodes, edges=edges)

    def apply_subject_severity(
        self, graph: InfrastructureGraph, severity: SignalSeverity
    ) -> InfrastructureGraph:
        """Return a copy of `graph` with the subject domain node's severity set.

        Split out from `build()` because the subject node's severity reflects
        the *final* fused verdict, which isn't known until after detection
        runs — everything else in the graph is knowable from enrichment alone.
        """
        updated_nodes = [
            node.model_copy(update={"severity": severity}) if node.id == SUBJECT_NODE_ID else node
            for node in graph.nodes
        ]
        return graph.model_copy(update={"nodes": updated_nodes})

    def _edge(
        self, source: str, target: str, edge_type: EdgeType, label: str, now: datetime
    ) -> InfrastructureEdge:
        return InfrastructureEdge(
            id=new_signal_id("edge"),
            source=source,
            target=target,
            type=edge_type,
            metadata={"label": label},
            first_seen=now,
            last_seen=now,
        )
