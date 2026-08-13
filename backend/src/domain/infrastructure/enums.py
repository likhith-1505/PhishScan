"""Typed vocabulary for infrastructure graph nodes and edges.

These are the *internal* domain enums — richer than what the current
frontend graph renderer understands. `NODE_TYPE_WIRE_VALUE` /
`EDGE_TYPE_WIRE_VALUE` map them down to the exact string values the
frontend's `InfrastructureNodeType` / `InfrastructureRelation` unions
accept today, so the API can stay internally expressive without forcing a
frontend rewrite. See `api/schemas/investigation.py` for where that mapping
is applied.
"""

from __future__ import annotations

from enum import StrEnum


class NodeType(StrEnum):
    DOMAIN = "domain"
    IP = "ip"
    ASN = "asn"
    REGISTRAR = "registrar"
    NAMESERVER = "nameserver"
    TLS_CERTIFICATE = "tls_certificate"
    # Reserved for later — content-hash-based clustering is not part of the
    # core pipeline yet (see AGENTS instructions for this milestone).
    HTML_HASH = "html_hash"
    FAVICON_HASH = "favicon_hash"


class EdgeType(StrEnum):
    RESOLVES_TO = "resolves_to"
    ANNOUNCED_BY = "announced_by"
    REGISTERED_WITH = "registered_with"
    DELEGATED_TO = "delegated_to"
    PRESENTS_CERT = "presents_cert"
    SHARES_SAN = "shares_san"
    STRUCTURALLY_IDENTICAL_TO = "structurally_identical_to"


# The current frontend graph component only knows about six node types and
# six relation types (see `src/types/investigation.ts` in the frontend).
# `HTML_HASH`/`FAVICON_HASH` are intentionally not emitted by the mock graph
# builder yet, so they have no wire mapping until the frontend adds support.
NODE_TYPE_WIRE_VALUE: dict[NodeType, str] = {
    NodeType.DOMAIN: "domain",
    NodeType.IP: "ip",
    NodeType.ASN: "asn",
    NodeType.REGISTRAR: "registrar",
    NodeType.NAMESERVER: "nameserver",
    NodeType.TLS_CERTIFICATE: "certificate",
}

EDGE_TYPE_WIRE_VALUE: dict[EdgeType, str] = {
    EdgeType.RESOLVES_TO: "resolves_to",
    EdgeType.ANNOUNCED_BY: "shares_asn",
    EdgeType.REGISTERED_WITH: "shares_registrar",
    EdgeType.DELEGATED_TO: "shares_nameserver",
    EdgeType.PRESENTS_CERT: "shares_certificate",
    EdgeType.SHARES_SAN: "shares_san",
    EdgeType.STRUCTURALLY_IDENTICAL_TO: "structurally_identical_to",
}
