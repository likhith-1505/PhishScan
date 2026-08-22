"""Typed vocabulary for infrastructure graph nodes and edges.

These are the *internal* domain enums, and — as of the frontend product
redesign — also exactly what the wire API emits: `api/schemas/investigation.py`
serializes `node.type.value` / `edge.type.value` directly, with no
translation layer. That wasn't always true; earlier builds mapped these
down through `NODE_TYPE_WIRE_VALUE`/`EDGE_TYPE_WIRE_VALUE` tables into a
narrower vocabulary the frontend originally shipped with with a
transductive graph model, and specifically mislabeled the edge types
(`ANNOUNCED_BY`, an IP -> ASN edge, was reported as `"shares_asn"` — a name
that actually describes a domain-to-domain sibling relationship, not "this
IP is announced by this ASN"; `REGISTERED_WITH`, `DELEGATED_TO`, and
`PRESENTS_CERT` had the same problem). The frontend's `InfrastructureNodeType`/
`InfrastructureRelation` unions were updated to match the real domain
vocabulary instead of the other way around — see
`src/types/investigation.ts` in the frontend repo, and
`backend/README.md`'s "Frontend contract" note for the full rationale.

`HTML_HASH`/`FAVICON_HASH` are reserved for later (content-hash-based
clustering isn't part of the pipeline yet) and are never emitted by
`GraphBuilder` today, so the frontend has no need to render them yet either.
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
    """The target is serving this certificate *now* — only ever emitted from
    a live TLS observation. A certificate-transparency entry never earns this
    edge; it gets `OBSERVED_IN_CT` instead. See `services/graph/builder.py`."""

    OBSERVED_IN_CT = "observed_in_ct"
    """A public CT log recorded this certificate for the target at some point.
    Evidence about the past, not a claim about what is being served."""

    SHARES_SAN = "shares_san"
    STRUCTURALLY_IDENTICAL_TO = "structurally_identical_to"
