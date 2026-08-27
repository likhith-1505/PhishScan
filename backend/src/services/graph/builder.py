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

Provenance semantics: every node and edge carries an `EvidenceProvenance`
derived from the `EnrichmentSource` of the provider that actually produced
the data — never a category string chosen by whichever branch of this
builder happened to run. That distinction is not cosmetic: it is the only
thing that keeps a fabricated address from serializing
identically to a resolved one. `EvidenceProvenance` is a required field with
no default, so a branch that cannot say where its data came from cannot
construct a node at all.

Certificate semantics: a live TLS observation and a certificate-transparency
entry are different evidence and are never interchangeable here. The target
only gets a `PRESENTS_CERT` edge to a certificate an actual TLS handshake
observed it serving; a CT log entry gets `OBSERVED_IN_CT`, which claims only
that the certificate was logged. When live TLS is unavailable there is no
`PRESENTS_CERT` edge at all — a CT entry is never promoted to fill the gap.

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

from domain.infrastructure.canonicalize import (
    canonical_domain,
    canonical_ip,
    hostname_self_variants,
    is_plausible_hostname,
    is_wildcard_san,
)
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
from domain.infrastructure.provenance import EvidenceProvenance, EvidenceSource
from domain.investigation.enums import SignalSeverity
from providers.asn.interface import AsnResult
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
        provenance: EvidenceProvenance,
        last_seen: datetime | None = None,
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
            provenance=provenance,
        )

    def graph(self) -> InfrastructureGraph:
        return InfrastructureGraph(nodes=list(self.nodes.values()), edges=list(self.edges.values()))


def _precedes(earlier: datetime | None, later: datetime | None) -> bool:
    """Whether `earlier` genuinely comes before `later`.

    Returns False when either is missing, and — deliberately — when the two
    cannot be compared at all. Mixing a naive and an aware datetime raises
    `TypeError` from `<`, and a provider that omits a timezone should not be
    able to crash graph construction.
    """
    if earlier is None or later is None:
        return False
    try:
        return earlier < later
    except TypeError:
        return False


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
                provenance=EvidenceProvenance.target(now),
            )
        )

        ip_nodes_by_address = self._add_dns_nodes(acc, subject_id, enrichment)
        self._add_asn_nodes(acc, ip_nodes_by_address, enrichment)
        self._add_registrar_node(acc, subject_id, enrichment)
        self._add_nameserver_nodes(acc, subject_id, enrichment)
        # Live TLS first, so that when the same certificate is both served
        # now and present in CT, the single merged node keeps the stronger
        # (directly-observed) provenance. Both edges are still emitted, so
        # "serving it now" and "CT logged it" both remain visible.
        self._add_live_tls_nodes(acc, subject_id, hostname, enrichment)
        self._add_certificate_transparency_nodes(acc, subject_id, hostname, enrichment)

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

        provenance = EvidenceProvenance.from_source(EvidenceSource.DNS, dns.source)
        observed_at = provenance.observed_at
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
                    provenance=provenance,
                )
            )
            acc.add_edge(
                subject_id,
                node_id,
                EdgeType.RESOLVES_TO,
                "resolves to",
                first_seen=observed_at,
                provenance=provenance,
            )

        return ip_nodes_by_address

    def _add_asn_nodes(
        self,
        acc: _GraphAccumulator,
        ip_nodes_by_address: dict[str, str],
        enrichment: EnrichmentResult,
    ) -> None:
        """An `ANNOUNCED_BY` edge for every address that got an ASN observation.

        This used to build a single node from a single `AsnResult`, because
        enrichment only ever looked up the first resolved address. A domain
        resolving into several networks now gets an edge per address, each
        independently supported by its own observation.

        Two addresses announced by one AS converge on one node — the ASN is one
        entity and duplicating it would misrepresent two edges into one network
        as two networks. Two addresses in different networks stay two nodes;
        those are genuinely distinct identities and must not be merged.
        """
        for observation in enrichment.asn_coverage.successful:
            asn = observation.result
            assert asn is not None  # guaranteed by AsnObservation's invariant
            self._add_one_asn(acc, ip_nodes_by_address, asn)

    def _add_one_asn(
        self, acc: _GraphAccumulator, ip_nodes_by_address: dict[str, str], asn: AsnResult
    ) -> None:
        try:
            node_id = asn_node_id(asn.asn)
        except ValueError:
            logger.warning("skipping malformed ASN value", extra={"value": asn.asn})
            return

        # The ANNOUNCED_BY edge is resolved *before* the node is created. An
        # ASN is only ever evidence about a specific address, so an ASN node
        # with no edge is an assertion about nothing — a network appearing in
        # the graph with no observed relationship to any IP the investigation
        # actually saw. That happened whenever the ASN result named an address
        # DNS had not returned.
        try:
            source_ip = canonical_ip(asn.ip_address)
        except ValueError:
            source_ip = None
        ip_node_id_for_asn = ip_nodes_by_address.get(source_ip) if source_ip else None
        if ip_node_id_for_asn is None:
            logger.warning(
                "skipping ASN observation for an address this investigation never observed",
                extra={"asn": asn.asn, "asn_ip_address": asn.ip_address},
            )
            return

        # Provenance is this observation's own — the lookup that established
        # *this* address's network, not a single aggregate source stamped
        # across every ASN edge in the graph.
        provenance = EvidenceProvenance.from_source(EvidenceSource.ASN, asn.source)
        observed_at = provenance.observed_at
        acc.add_node(
            InfrastructureNode(
                id=node_id,
                type=NodeType.ASN,
                label=asn.asn,
                metadata={
                    # The AS name when the provider reported one, and a generic
                    # label when it did not — never the ASN restated under the
                    # key `organization`, which read as an operator name.
                    "description": asn.organization or "Announcing network",
                    "asn": asn.asn,
                    **({"organization": asn.organization} if asn.organization else {}),
                    **({"prefix": asn.prefix} if asn.prefix else {}),
                    # Recorded whenever the address has more than one origin, so
                    # the graph carries the fact that `asn` is a selection among
                    # several rather than the sole announcing network.
                    **(
                        {
                            "origin_asns": list(asn.origin_asns),
                            "origin_selection": asn.origin_selection,
                        }
                        if len(asn.origin_asns) > 1
                        else {}
                    ),
                },
                first_seen=observed_at,
                last_seen=None,
                provenance=provenance,
            )
        )
        acc.add_edge(
            ip_node_id_for_asn,
            node_id,
            EdgeType.ANNOUNCED_BY,
            "announced by",
            first_seen=observed_at,
            provenance=provenance,
        )

    def _add_registrar_node(
        self, acc: _GraphAccumulator, subject_id: str, enrichment: EnrichmentResult
    ) -> None:
        rdap = enrichment.rdap
        if not rdap or not rdap.registrar:
            return
        node_id = registrar_node_id(name=rdap.registrar, registrar_id=rdap.registrar_id)
        provenance = EvidenceProvenance.from_source(EvidenceSource.RDAP, rdap.source)
        observed_at = provenance.observed_at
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
                provenance=provenance,
            )
        )
        acc.add_edge(
            subject_id,
            node_id,
            EdgeType.REGISTERED_WITH,
            "registered with",
            first_seen=observed_at,
            provenance=provenance,
        )

    def _add_nameserver_nodes(
        self, acc: _GraphAccumulator, subject_id: str, enrichment: EnrichmentResult
    ) -> None:
        dns = enrichment.dns
        rdap = enrichment.rdap

        if dns and dns.nameservers:
            hostnames = dns.nameservers
            provenance = EvidenceProvenance.from_source(EvidenceSource.DNS, dns.source)
        elif rdap and rdap.nameservers:
            hostnames = rdap.nameservers
            provenance = EvidenceProvenance.from_source(EvidenceSource.RDAP, rdap.source)
        else:
            return
        observed_at = provenance.observed_at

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
                    provenance=provenance,
                )
            )
            acc.add_edge(
                subject_id,
                node_id,
                EdgeType.DELEGATED_TO,
                "delegated to",
                first_seen=observed_at,
                provenance=provenance,
            )

    def _add_live_tls_nodes(
        self, acc: _GraphAccumulator, subject_id: str, hostname: str, enrichment: EnrichmentResult
    ) -> None:
        """The certificate the target is actually serving, if a handshake saw one.

        This is the *only* producer of a `PRESENTS_CERT` edge. When live TLS
        is unavailable the graph simply has no such edge, and the absence is
        the honest answer — the investigation's diagnostics record why the
        handshake did not happen (see `providers/tls/live.py`'s error codes).
        """
        tls = enrichment.live_tls
        if not tls or not tls.certificate:
            return

        cert = tls.certificate
        provenance = EvidenceProvenance.from_source(EvidenceSource.LIVE_TLS, tls.source)
        observed_at = provenance.observed_at
        # The SHA-256 fingerprint is a certificate's exact cryptographic
        # identity, so it is preferred over the issuer/serial fallback when
        # the handshake gave us one.
        cert_id = certificate_node_id(
            certificate_id=tls.fingerprint_sha256,
            issuer=cert.issuer,
            serial_number=cert.serial_number,
        )
        wildcard_sans = [name for name in tls.san_names if is_wildcard_san(name)]
        acc.add_node(
            InfrastructureNode(
                id=cert_id,
                type=NodeType.TLS_CERTIFICATE,
                label=cert.issuer,
                metadata={
                    "description": "Live TLS certificate",
                    "issuer": cert.issuer,
                    "subject": cert.subject,
                    "san_names": tls.san_names,
                    "issued_at": cert.valid_from.isoformat(),
                    "expires_at": cert.valid_to.isoformat(),
                    "serial_number": cert.serial_number,
                    "is_self_signed": cert.is_self_signed,
                    # Two observations that "a certificate was obtained" does
                    # not imply: whether it actually covers the investigated
                    # hostname (RFC 6125), and where the observation instant
                    # fell in its validity window. Recorded on the node so the
                    # judgment is traceable to the observation that produced
                    # it, rather than recomputed by whoever displays it.
                    **({"matches_hostname": tls.matches_hostname} if tls.matches_hostname is not None else {}),
                    **({"validity": tls.validity.value} if tls.validity is not None else {}),
                    **({"fingerprint_sha256": tls.fingerprint_sha256} if tls.fingerprint_sha256 else {}),
                    **({"negotiated_protocol": tls.negotiated_protocol} if tls.negotiated_protocol else {}),
                    # Which endpoint served it: a hostname can resolve to many
                    # addresses and they need not agree on the certificate.
                    **({"peer_address": tls.peer_address} if tls.peer_address else {}),
                    **({"wildcard_sans": wildcard_sans} if wildcard_sans else {}),
                },
                severity=SignalSeverity.HIGH_RISK if cert.is_self_signed else SignalSeverity.INFO,
                first_seen=observed_at,
                last_seen=None,
                provenance=provenance,
            )
        )
        acc.add_edge(
            subject_id,
            cert_id,
            EdgeType.PRESENTS_CERT,
            "presents cert",
            first_seen=observed_at,
            provenance=provenance,
        )
        self._add_san_siblings(
            acc,
            subject_id=subject_id,
            hostname=hostname,
            cert_id=cert_id,
            san_names=tls.san_names,
            observed_at=observed_at,
            provenance=provenance,
        )

    def _add_certificate_transparency_nodes(
        self, acc: _GraphAccumulator, subject_id: str, hostname: str, enrichment: EnrichmentResult
    ) -> None:
        """Certificates a public CT log recorded for this domain.

        Attached with `OBSERVED_IN_CT`, never `PRESENTS_CERT`: a CT entry is
        proof a certificate was *issued*, and says nothing about what is being
        served today. The two genuinely disagree in practice — a domain that
        has since rotated CAs will have a recent CT entry naming the old
        issuer — which is exactly why promoting one to the other produced
        confidently wrong answers before this split existed.
        """
        ct = enrichment.certificate_transparency
        if not ct or not ct.certificate:
            return

        cert = ct.certificate
        retrieved_at = ct.source.retrieved_at if ct.source else None
        if ct.observed_at is not None and _precedes(ct.observed_at, retrieved_at):
            # Two genuinely distinct instants: when the log recorded it, and
            # when we read the log.
            cert_first_seen: datetime | None = ct.observed_at
            cert_last_seen: datetime | None = retrieved_at
        else:
            # `observed_at` comes from the CT log's own `entry_timestamp`,
            # which is external data this service does not control. A value
            # at or after our retrieval time is not a usable observation
            # instant: it produced nodes whose `first_seen` was later than
            # their `last_seen`, and a far-future timestamp was presented as
            # something we had observed. Both are temporally impossible, and
            # `ml.dataset.temporal.graph_at_time` filters training samples on
            # `first_seen` — so a manipulated one changes which evidence a
            # future model is allowed to see.
            #
            # Falling back to the retrieval time is the conservative answer:
            # we know for certain we saw this certificate then.
            if ct.observed_at is not None:
                logger.warning(
                    "discarding out-of-order certificate observation timestamp",
                    extra={
                        "hostname": hostname,
                        "observed_at": ct.observed_at.isoformat(),
                        "retrieved_at": retrieved_at.isoformat() if retrieved_at else None,
                    },
                )
            cert_first_seen = retrieved_at
            cert_last_seen = None

        # Derived from the *guarded* instant above, never from the raw
        # `ct.observed_at`. Computing this from the raw value meant the guard
        # only ever protected `first_seen`/`last_seen`: the discarded
        # timestamp still reached `provenance.observed_at` on the certificate
        # node, its SAN-sibling domain nodes, and the `observed_in_ct` and
        # `shares_san` edges — so a CT log entry claiming a future
        # `entry_timestamp` was serialized to the API as an observation
        # instant in the future, on the same node whose `first_seen` had just
        # been corrected, and the warning logged above said the value had
        # been discarded when it had not. One instant, one derivation.
        provenance = EvidenceProvenance.from_source(
            EvidenceSource.CERTIFICATE_TRANSPARENCY, ct.source, historical_at=cert_first_seen
        )

        # The DER digest first, exactly as the live-TLS branch does. A CT
        # provider's record id identifies *its own log entry*, not the
        # certificate — so one certificate observed both live and in CT
        # produced two graph nodes. wikipedia.org demonstrated it: identical
        # fingerprints, node ids `ctid-16313322805` and `ctid-08e0b65d…`.
        # crt.sh reports no digest, so its record id remains the fallback.
        cert_id = certificate_node_id(
            certificate_id=ct.fingerprint_sha256 or ct.certificate_id,
            issuer=cert.issuer,
            serial_number=cert.serial_number,
        )
        wildcard_sans = [name for name in ct.san_names if is_wildcard_san(name)]
        acc.add_node(
            InfrastructureNode(
                id=cert_id,
                type=NodeType.TLS_CERTIFICATE,
                label=cert.issuer,
                metadata={
                    "description": "Certificate transparency record",
                    "issuer": cert.issuer,
                    "subject": cert.subject,
                    "san_names": ct.san_names,
                    "issued_at": cert.valid_from.isoformat(),
                    "expires_at": cert.valid_to.isoformat(),
                    "serial_number": cert.serial_number,
                    # A raw, directly-observed cryptographic property of the
                    # certificate itself — not a judgment call, not derived
                    # from any label. Stored explicitly so a feature encoder
                    # (see ml/graphsage/) never needs to read `severity`
                    # (which, on the *subject* node, reflects the fusion
                    # verdict and would be leakage).
                    "is_self_signed": cert.is_self_signed,
                    **({"certificate_id": ct.certificate_id} if ct.certificate_id else {}),
                    **({"wildcard_sans": wildcard_sans} if wildcard_sans else {}),
                },
                severity=SignalSeverity.HIGH_RISK if cert.is_self_signed else SignalSeverity.INFO,
                first_seen=cert_first_seen,
                last_seen=cert_last_seen,
                provenance=provenance,
            )
        )
        acc.add_edge(
            subject_id,
            cert_id,
            EdgeType.OBSERVED_IN_CT,
            "observed in CT",
            first_seen=cert_first_seen,
            last_seen=cert_last_seen,
            provenance=provenance,
        )
        self._add_san_siblings(
            acc,
            subject_id=subject_id,
            hostname=hostname,
            cert_id=cert_id,
            san_names=ct.san_names,
            observed_at=cert_first_seen,
            provenance=provenance,
        )

    def _add_san_siblings(
        self,
        acc: _GraphAccumulator,
        *,
        subject_id: str,
        hostname: str,
        cert_id: str,
        san_names: list[str],
        observed_at: datetime | None,
        provenance: EvidenceProvenance,
    ) -> None:
        """Other domains covered by `cert_id`'s SAN list.

        Shared by the live-TLS and CT paths — the relationship "this
        certificate also covers that domain" is the same fact either way, and
        each sibling inherits the provenance of whichever observation
        actually reported it, so a SAN read off a simulated certificate stays
        marked simulated.
        """
        target_variants = hostname_self_variants(hostname)
        seen_siblings: set[str] = set()
        for raw_name in san_names:
            if is_wildcard_san(raw_name):
                continue  # never a literal Domain node — see canonicalize.is_wildcard_san
            name = canonical_domain(raw_name)
            if not name or name in target_variants or name in seen_siblings:
                continue
            if not is_plausible_hostname(name):
                # A SAN list is chosen by whoever requested the certificate and
                # recorded by the log without validation, so it can carry
                # entries that are not hostnames at all (`not a hostname!`,
                # `-`, `a..b.com` were all observed producing Domain nodes).
                # Building a node for one asserts infrastructure that cannot
                # exist. The entry stays in the certificate node's `san_names`,
                # which is the raw observation; what is declined is the claim
                # that it names a domain.
                logger.info(
                    "skipping implausible SAN entry",
                    extra={"hostname": hostname, "san_entry": name},
                )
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
                    # No severity. Appearing in a certificate's SAN list is not
                    # evidence of anything about a domain: every organisation
                    # that serves more than one hostname from one certificate
                    # produces these, and the overwhelming majority of them are
                    # the organisation's own properties.
                    #
                    # Marking them SUSPICIOUS was a security judgment the graph
                    # builder had no basis to make, and it was load-bearing:
                    # `StructuralGraphDetector` counts suspicious neighbours, so a
                    # legitimate multi-domain certificate drove the graph score
                    # straight to its ceiling. wikipedia.org (41 SANs),
                    # google.com (65), amazon.com (47) and microsoft.com (163)
                    # were all classified `suspicious` on that basis alone.
                    #
                    # The relationship itself is still recorded — SHARES_SAN and
                    # STRUCTURALLY_IDENTICAL_TO below — because it is real
                    # observed evidence. What is removed is the unsupported
                    # claim about what it means.
                    first_seen=observed_at,
                    last_seen=None,
                    provenance=provenance,
                )
            )
            acc.add_edge(
                cert_id,
                sibling_id,
                EdgeType.SHARES_SAN,
                "shares SAN",
                first_seen=observed_at,
                provenance=provenance,
            )
            # A derived, higher-level edge kept alongside the raw SHARES_SAN
            # evidence above: FindingEngine and the orchestrator's related-
            # domains panel key off STRUCTURALLY_IDENTICAL_TO specifically
            # (see services/findings/engine.py), so this isn't optional —
            # it's how "two domains present the same certificate" already
            # surfaces as a finding and in the API's relatedDomains field.
            # Its provenance is `derived`, not the certificate's: no single
            # provider reports this relationship — it is computed by
            # comparing two separately-observed SHARES_SAN facts (see the
            # milestone's OBSERVED-vs-DERIVED product principle).
            acc.add_edge(
                subject_id,
                sibling_id,
                EdgeType.STRUCTURALLY_IDENTICAL_TO,
                "structurally identical to",
                first_seen=observed_at,
                provenance=EvidenceProvenance.derived(observed_at),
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
