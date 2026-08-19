"""Builds a typed `InfrastructureGraph` from enrichment results.

Deliberately has no knowledge of providers, mock or real, and makes no
network calls of its own — it only reads the `EnrichmentResult` it's given
and turns whatever is actually present into nodes and edges. Missing
enrichment (a failed DNS lookup, no certificate on file, ...) simply means
fewer nodes, never a fabricated placeholder. This is the "canonical graph"
layer described in `backend/README.md`: node/edge identity is deterministic
(see `domain.infrastructure.identity`), never a random UUID, so the same
underlying domain/IP/ASN/registrar/nameserver/certificate always produces
the same node whenever it's observed.

Timestamp semantics (see also `backend/README.md`): every node/edge's
`first_seen` is the relevant provider's own `EnrichmentSource.retrieved_at`
— when *we* fetched that piece of evidence — never the graph-build instant.
`last_seen` is left unset unless there are genuinely two distinct
observation timestamps to report (currently only true for certificates,
where the CT log's own `observed_at` can predate our `retrieved_at`).
Inventing a `last_seen` equal to `first_seen` would imply a second
observation that never happened, so this build deliberately doesn't do
that — see PART 13 of the graph milestone spec this module implements.
"""

from __future__ import annotations

import logging
from datetime import datetime

from domain.infrastructure.canonicalize import canonical_domain, canonical_ip, is_wildcard_san
from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.identity import (
    asn_node_id,
    certificate_node_id,
    domain_node_id,
    edge_id,
    ip_node_id,
    nameserver_node_id,
    registrar_node_id,
)
from domain.infrastructure.models import InfrastructureEdge, InfrastructureGraph, InfrastructureNode
from domain.investigation.enums import SignalSeverity
from services.enrichment.models import EnrichmentResult
from utils.clock import Clock, SystemClock

logger = logging.getLogger("phishscan.graph")


def subject_node_id(hostname: str) -> str:
    """The graph node ID for an investigation's own target domain.

    A thin, named wrapper around `domain_node_id` so callers outside this
    module (the orchestrator, the graph-context calculator) never have to
    know that a domain node's ID happens to be derived from
    `canonical_domain` — they just need "the target's node ID".
    """
    return domain_node_id(hostname)


class _GraphAccumulator:
    """Builds up a deduplicated node/edge set as `GraphBuilder.build()` walks the enrichment.

    Nodes are keyed by their deterministic ID: adding the "same" node twice
    (two SAN entries that canonicalize to one domain, for instance) merges
    rather than duplicates. Edges are keyed by `(source, type, target)` via
    `edge_id`, so the same relationship observed twice collapses to one edge.
    """

    def __init__(self) -> None:
        self.nodes: dict[str, InfrastructureNode] = {}
        self.edges: dict[str, InfrastructureEdge] = {}

    def add_node(self, node: InfrastructureNode) -> InfrastructureNode:
        existing = self.nodes.get(node.id)
        if existing is None:
            self.nodes[node.id] = node
            return node
        first_seen = _earliest(existing.first_seen, node.first_seen)
        last_seen = _latest(existing.last_seen, node.last_seen)
        if first_seen != existing.first_seen or last_seen != existing.last_seen:
            existing = existing.model_copy(
                update={"first_seen": first_seen, "last_seen": last_seen}
            )
            self.nodes[node.id] = existing
        return existing

    def add_edge(
        self,
        source: str,
        target: str,
        edge_type: EdgeType,
        label: str,
        *,
        first_seen: datetime | None,
        last_seen: datetime | None = None,
        evidence_source: str | None = None,
    ) -> None:
        eid = edge_id(source, edge_type, target)
        if eid in self.edges:
            return
        self.edges[eid] = InfrastructureEdge(
            id=eid,
            source=source,
            target=target,
            type=edge_type,
            metadata={"label": label},
            first_seen=first_seen,
            last_seen=last_seen,
            evidence_source=evidence_source,
        )

    def graph(self) -> InfrastructureGraph:
        return InfrastructureGraph(nodes=list(self.nodes.values()), edges=list(self.edges.values()))


def _earliest(a: datetime | None, b: datetime | None) -> datetime | None:
    if a is None:
        return b
    if b is None:
        return a
    return min(a, b)


def _latest(a: datetime | None, b: datetime | None) -> datetime | None:
    if a is None:
        return b
    if b is None:
        return a
    return max(a, b)


class GraphBuilder:
    def __init__(self, clock: Clock | None = None) -> None:
        self._clock = clock or SystemClock()

    def build(self, hostname: str, enrichment: EnrichmentResult) -> InfrastructureGraph:
        now = self._clock.now()
        acc = _GraphAccumulator()
        subject_id = subject_node_id(hostname)

        subject_metadata: dict[str, object] = {
            "description": "Domain",
            "canonical_domain": canonical_domain(hostname),
        }
        rdap = enrichment.rdap
        if rdap and rdap.registered_on:
            # RDAP's registration facts, already flowing through this
            # function for the registrar node below — attaching them to the
            # subject node too is what lets a feature encoder (see
            # ml/graphsage/) compute a domain-age feature without reaching
            # back into raw enrichment. Never exposed on the wire: the API
            # mapper only ever reads metadata["description"].
            subject_metadata["registered_on"] = rdap.registered_on.isoformat()
            if rdap.domain_age_days is not None:
                subject_metadata["domain_age_days"] = rdap.domain_age_days

        acc.add_node(
            InfrastructureNode(
                id=subject_id,
                type=NodeType.DOMAIN,
                label=hostname,
                metadata=subject_metadata,
                is_subject=True,
                first_seen=now,
                last_seen=None,
                evidence_source="target",
            )
        )

        ip_nodes_by_address = self._add_dns_nodes(acc, subject_id, enrichment)
        self._add_asn_node(acc, ip_nodes_by_address, enrichment)
        self._add_registrar_node(acc, subject_id, enrichment)
        self._add_nameserver_nodes(acc, subject_id, enrichment)
        self._add_certificate_and_san_nodes(acc, subject_id, hostname, enrichment)

        return acc.graph()

    # -- per-source node/edge construction ---------------------------------

    def _add_dns_nodes(
        self, acc: _GraphAccumulator, subject_id: str, enrichment: EnrichmentResult
    ) -> dict[str, str]:
        """Returns canonical-IP -> node-ID, so `_add_asn_node` can attach the
        ANNOUNCED_BY edge to whichever specific IP the ASN lookup actually covered."""
        ip_nodes_by_address: dict[str, str] = {}
        dns = enrichment.dns
        if not dns:
            return ip_nodes_by_address

        observed_at = dns.source.retrieved_at if dns.source else None
        for raw_address in dns.ip_addresses:
            try:
                address = canonical_ip(raw_address)
            except ValueError:
                logger.warning(
                    "skipping malformed IP literal from DNS", extra={"value": raw_address}
                )
                continue
            if address in ip_nodes_by_address:
                continue
            node_id = ip_node_id(address)
            ip_nodes_by_address[address] = node_id
            acc.add_node(
                InfrastructureNode(
                    id=node_id,
                    type=NodeType.IP,
                    label=address,
                    metadata={
                        "description": "Hosting IP",
                        "address": address,
                        "version": f"IPv{6 if ':' in address else 4}",
                    },
                    first_seen=observed_at,
                    last_seen=None,
                    evidence_source="dns",
                )
            )
            acc.add_edge(
                subject_id,
                node_id,
                EdgeType.RESOLVES_TO,
                "resolves to",
                first_seen=observed_at,
                evidence_source="dns",
            )

        return ip_nodes_by_address

    def _add_asn_node(
        self,
        acc: _GraphAccumulator,
        ip_nodes_by_address: dict[str, str],
        enrichment: EnrichmentResult,
    ) -> None:
        asn = enrichment.asn
        if not asn:
            return
        try:
            node_id = asn_node_id(asn.asn)
        except ValueError:
            logger.warning("skipping malformed ASN value", extra={"value": asn.asn})
            return

        observed_at = asn.source.retrieved_at if asn.source else None
        acc.add_node(
            InfrastructureNode(
                id=node_id,
                type=NodeType.ASN,
                label=asn.asn,
                metadata={
                    "description": asn.organization,
                    "asn": asn.asn,
                    "organization": asn.organization,
                    **({"prefix": asn.prefix} if asn.prefix else {}),
                },
                first_seen=observed_at,
                last_seen=None,
                evidence_source="asn",
            )
        )

        # Only the specific IP the ASN lookup actually covered gets the edge
        # — see EnrichmentResult.asn.ip_address, which names it explicitly.
        try:
            source_ip = canonical_ip(asn.ip_address)
        except ValueError:
            source_ip = None
        ip_node_id_for_asn = ip_nodes_by_address.get(source_ip) if source_ip else None
        if ip_node_id_for_asn:
            acc.add_edge(
                ip_node_id_for_asn,
                node_id,
                EdgeType.ANNOUNCED_BY,
                "announced by",
                first_seen=observed_at,
                evidence_source="asn",
            )

    def _add_registrar_node(
        self, acc: _GraphAccumulator, subject_id: str, enrichment: EnrichmentResult
    ) -> None:
        rdap = enrichment.rdap
        if not rdap or not rdap.registrar:
            return
        node_id = registrar_node_id(name=rdap.registrar, registrar_id=rdap.registrar_id)
        observed_at = rdap.source.retrieved_at if rdap.source else None
        acc.add_node(
            InfrastructureNode(
                id=node_id,
                type=NodeType.REGISTRAR,
                label=rdap.registrar,
                metadata={
                    "description": "Registrar",
                    **({"registrar_id": rdap.registrar_id} if rdap.registrar_id else {}),
                },
                first_seen=observed_at,
                last_seen=None,
                evidence_source="rdap",
            )
        )
        acc.add_edge(
            subject_id,
            node_id,
            EdgeType.REGISTERED_WITH,
            "registered with",
            first_seen=observed_at,
            evidence_source="rdap",
        )

    def _add_nameserver_nodes(
        self, acc: _GraphAccumulator, subject_id: str, enrichment: EnrichmentResult
    ) -> None:
        dns = enrichment.dns
        rdap = enrichment.rdap

        if dns and dns.nameservers:
            hostnames = dns.nameservers
            observed_at = dns.source.retrieved_at if dns.source else None
            evidence_source = "dns"
        elif rdap and rdap.nameservers:
            hostnames = rdap.nameservers
            observed_at = rdap.source.retrieved_at if rdap.source else None
            evidence_source = "rdap"
        else:
            return

        seen: set[str] = set()
        for raw_hostname in hostnames:
            canonical = canonical_domain(raw_hostname)
            if not canonical or canonical in seen:
                continue
            seen.add(canonical)
            node_id = nameserver_node_id(canonical)
            acc.add_node(
                InfrastructureNode(
                    id=node_id,
                    type=NodeType.NAMESERVER,
                    label=canonical,
                    metadata={"description": "Nameserver"},
                    first_seen=observed_at,
                    last_seen=None,
                    evidence_source=evidence_source,
                )
            )
            acc.add_edge(
                subject_id,
                node_id,
                EdgeType.DELEGATED_TO,
                "delegated to",
                first_seen=observed_at,
                evidence_source=evidence_source,
            )

    def _add_certificate_and_san_nodes(
        self, acc: _GraphAccumulator, subject_id: str, hostname: str, enrichment: EnrichmentResult
    ) -> None:
        ct = enrichment.certificate_transparency
        if not ct:
            return

        cert_id: str | None = None
        cert_first_seen: datetime | None = None
        cert_last_seen: datetime | None = None

        if ct.certificate:
            cert = ct.certificate
            cert_id = certificate_node_id(
                certificate_id=ct.certificate_id,
                issuer=cert.issuer,
                serial_number=cert.serial_number,
            )
            retrieved_at = ct.source.retrieved_at if ct.source else None
            if ct.observed_at is not None:
                cert_first_seen = ct.observed_at
                cert_last_seen = retrieved_at
            else:
                cert_first_seen = retrieved_at

            wildcard_sans = [name for name in ct.san_names if is_wildcard_san(name)]
            acc.add_node(
                InfrastructureNode(
                    id=cert_id,
                    type=NodeType.TLS_CERTIFICATE,
                    label=cert.issuer,
                    metadata={
                        "description": "TLS Certificate",
                        "issuer": cert.issuer,
                        "san_names": ct.san_names,
                        "issued_at": cert.valid_from.isoformat(),
                        "expires_at": cert.valid_to.isoformat(),
                        # A raw, directly-observed cryptographic property of
                        # the certificate itself — not a judgment call, not
                        # derived from any label. Stored explicitly so a
                        # feature encoder (see ml/graphsage/) never needs to
                        # read `severity` (which, on the *subject* node,
                        # reflects the fusion verdict and would be leakage).
                        "is_self_signed": cert.is_self_signed,
                        **({"certificate_id": ct.certificate_id} if ct.certificate_id else {}),
                        **({"wildcard_sans": wildcard_sans} if wildcard_sans else {}),
                    },
                    severity=SignalSeverity.HIGH_RISK
                    if cert.is_self_signed
                    else SignalSeverity.INFO,
                    first_seen=cert_first_seen,
                    last_seen=cert_last_seen,
                    evidence_source="certificate_transparency",
                )
            )
            acc.add_edge(
                subject_id,
                cert_id,
                EdgeType.PRESENTS_CERT,
                "presents cert",
                first_seen=cert_first_seen,
                evidence_source="certificate_transparency",
            )

        if cert_id is None:
            # No certificate node to be the source of a SHARES_SAN edge —
            # san_names can still be non-empty here (crt.sh returned log
            # entries but none had parseable validity dates), but without a
            # certificate entity there's nothing evidence-backed to hang a
            # relationship off. See services/ct/crt_sh.py's edge cases.
            return

        target_variants = {
            canonical_domain(hostname),
            canonical_domain(f"www.{hostname}"),
            canonical_domain(hostname.removeprefix("www.")),
        }
        seen_siblings: set[str] = set()
        for raw_name in ct.san_names:
            if is_wildcard_san(raw_name):
                continue  # never a literal Domain node — see canonicalize.is_wildcard_san
            name = canonical_domain(raw_name)
            if not name or name in target_variants or name in seen_siblings:
                continue
            seen_siblings.add(name)

            sibling_id = domain_node_id(name)
            acc.add_node(
                InfrastructureNode(
                    id=sibling_id,
                    type=NodeType.DOMAIN,
                    label=name,
                    metadata={
                        "description": "Related domain (shares TLS certificate SAN)",
                        "canonical_domain": name,
                    },
                    severity=SignalSeverity.SUSPICIOUS,
                    first_seen=cert_first_seen,
                    last_seen=None,
                    evidence_source="certificate_transparency",
                )
            )
            acc.add_edge(
                cert_id,
                sibling_id,
                EdgeType.SHARES_SAN,
                "shares SAN",
                first_seen=cert_first_seen,
                evidence_source="certificate_transparency",
            )
            # A derived, higher-level edge kept alongside the raw SHARES_SAN
            # evidence above: FindingEngine and the orchestrator's related-
            # domains panel key off STRUCTURALLY_IDENTICAL_TO specifically
            # (see services/findings/engine.py), so this isn't optional —
            # it's how "two domains present the same certificate" already
            # surfaces as a finding and in the API's relatedDomains field.
            # Its evidence_source is "derived-from-observation", not
            # "certificate_transparency": no single provider reports this
            # relationship directly — it's computed by comparing two
            # separately-observed SHARES_SAN facts (see the milestone's
            # OBSERVED-vs-DERIVED product principle).
            acc.add_edge(
                subject_id,
                sibling_id,
                EdgeType.STRUCTURALLY_IDENTICAL_TO,
                "structurally identical to",
                first_seen=cert_first_seen,
                evidence_source="derived-from-observation",
            )

    def apply_subject_severity(
        self, graph: InfrastructureGraph, severity: SignalSeverity
    ) -> InfrastructureGraph:
        """Return a copy of `graph` with the subject domain node's severity set.

        Split out from `build()` because the subject node's severity reflects
        the *final* fused verdict, which isn't known until after detection
        runs — everything else in the graph is knowable from enrichment alone.
        """
        updated_nodes = [
            node.model_copy(update={"severity": severity}) if node.is_subject else node
            for node in graph.nodes
        ]
        return graph.model_copy(update={"nodes": updated_nodes})
