"""Deterministic node/edge identity for the infrastructure graph.

Every node ID here is derived purely from the entity's canonical form —
never a random UUID — so the same underlying domain, IP, ASN, registrar,
nameserver, or certificate produces the same node ID every time it's
observed, this investigation or a future one. That stability is what makes
the graph usable as GraphSAGE input later: node identity has to be
consistent across snapshots for embeddings to mean anything.

Edge IDs are likewise derived from (source, relation type, target) rather
than randomly generated, so re-running enrichment for the same domain never
produces a "new" edge ID for what is logically the same relationship.
"""

from __future__ import annotations

import hashlib

from domain.infrastructure.canonicalize import (
    canonical_asn,
    canonical_domain,
    canonical_ip,
    canonical_nameserver,
    canonical_registrar_identity,
    certificate_identity,
)
from domain.infrastructure.enums import EdgeType


def domain_node_id(hostname: str) -> str:
    return f"domain:{canonical_domain(hostname)}"


def ip_node_id(ip_address: str) -> str:
    return f"ip:{canonical_ip(ip_address)}"


def asn_node_id(asn: str) -> str:
    return f"asn:{canonical_asn(asn)}"


def registrar_node_id(*, name: str | None, registrar_id: str | None) -> str:
    return f"registrar:{canonical_registrar_identity(name=name, registrar_id=registrar_id)}"


def nameserver_node_id(hostname: str) -> str:
    return f"nameserver:{canonical_nameserver(hostname)}"


def certificate_node_id(*, certificate_id: str | None, issuer: str | None, serial_number: str | None) -> str:
    return f"certificate:{certificate_identity(certificate_id=certificate_id, issuer=issuer, serial_number=serial_number)}"


def edge_id(source: str, edge_type: EdgeType, target: str) -> str:
    """Deterministic from (source, relation type, target) alone — the same
    logical relationship always gets the same edge ID, so rebuilding the
    graph for the same investigation doesn't churn edge identity, and two
    equivalent observations collapse to one edge rather than duplicating.
    """
    digest = hashlib.sha256(f"{source}|{edge_type.value}|{target}".encode()).hexdigest()
    return f"edge_{digest[:16]}"
