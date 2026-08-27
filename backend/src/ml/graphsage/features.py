"""`GraphFeatureEncoder`: turns a product `InfrastructureGraph` into plain,
deterministic, tensor-framework-agnostic feature data.

This module deliberately never imports `torch` — its output (`EncodedGraph`)
is plain Python (dataclasses, tuples, floats, ints), not tensors. That's the
first half of the "clean adapters" boundary the GraphSAGE milestone spec
asks for: `GraphFeatureEncoder` (this file, pure Python) hands off to
`GraphSAGEInputBuilder` (`input_builder.py`, where `torch` first appears).
Nothing in `domain.infrastructure` — the product graph model consumed here
— ever imports `torch` either.

FEATURE SCHEMA
===============
Every node gets one fixed-width dense vector (`NODE_DENSE_FEATURE_NAMES`,
27 slots) plus four hashed-categorical bucket indices. Slots that don't
apply to a node's type are left at 0.0 — never `NaN`, never omitted (fixed
width across all node types is what lets one shared GraphSAGE layer stack
process every node type homogeneously; see `backend/README.md`'s
"heterogeneous graph handling" section for why this project chose that over
a fully heterogeneous architecture).

Dense features (all deterministic, scaled with `log1p` where the raw value
is an unbounded count/duration so a handful of outliers can't dominate):

  node_type_onehot[6]        DOMAIN/IP/ASN/REGISTRAR/NAMESERVER/TLS_CERTIFICATE
  is_subject                 1.0 for the investigation's own target node
  hostname_length_scaled     DOMAIN, NAMESERVER
  label_count_scaled         DOMAIN, NAMESERVER — hostname.split(".") length
  subdomain_depth_scaled     DOMAIN, NAMESERVER — max(0, label_count - 2);
                              an approximation, not public-suffix-list-aware
                              (see LIMITATIONS below)
  is_punycode                DOMAIN, NAMESERVER — any label starts "xn--"
  has_first_seen             all — presence flag for the next feature
  observation_age_days_scaled all — reference_time - node.first_seen
  has_domain_age              DOMAIN — presence flag for the next feature
  domain_age_days_scaled      DOMAIN — from RDAP-derived node metadata
  resolves_to_out_degree_scaled DOMAIN — # resolved IPs, from graph structure
  delegated_to_out_degree_scaled DOMAIN — # nameservers, from graph structure
  resolves_to_in_degree_scaled  IP — # domains observed resolving to it
  is_ipv6                     IP
  has_prefix                  ASN — presence flag for the next feature
  prefix_length_scaled        ASN — from the announced CIDR prefix
  has_cert_validity           TLS_CERTIFICATE — presence flag for the next two
  cert_age_days_scaled         TLS_CERTIFICATE — reference_time - issued_at
  cert_validity_duration_days_scaled TLS_CERTIFICATE — expires_at - issued_at
  cert_san_count_scaled        TLS_CERTIFICATE
  is_self_signed               TLS_CERTIFICATE — a raw, directly-observed
                                cryptographic property (see LEAKAGE POLICY)
  shares_suffix_with_target    NAMESERVER — same registrable-domain-ish
                                suffix as the target (self-hosted vs. a
                                third-party DNS provider)

Hashed categorical buckets (see `_hash_bucket`): `asn_bucket`,
`asn_org_bucket`, `registrar_bucket`, `issuer_bucket`. These are indices
into `nn.Embedding` tables owned by the *model* (`model.py`), not learned
here — this module only computes which bucket a raw string hashes into,
deterministically, via SHA-256 (never Python's built-in `hash()`, which is
randomized per-process and would break reproducibility across restarts).
This is the project's answer to "do not encode raw IDs like AS12345 or a
certificate ID as arbitrary scalar features" — see LEAKAGE POLICY.

LEAKAGE POLICY
===============
This encoder never reads `InfrastructureNode.severity`, on any node type,
for any reason. On the subject node, severity is set *after* the fusion
detector runs (see `services/graph/builder.py::apply_subject_severity`) —
reading it would mean training/inference on the very verdict this
representation is meant to help produce later, the textbook leakage case
this milestone's spec calls out explicitly. On sibling domain nodes,
severity is a hard-coded heuristic marker set by the graph builder, not an
organic infrastructure signal either. Excluding `severity` uniformly, with
no per-type exception, is a deliberately simple, audit-friendly policy —
see `tests/ml/test_leakage_policy.py`, which asserts that two graphs
identical except for node severity produce byte-identical encoded features.

Every other field this encoder reads is either (a) a raw, directly observed
infrastructure fact available the moment PhishScan looks up DNS/RDAP/CT/ASN
data for a domain (hostname structure, IP family, ASN/registrar/issuer
identity, certificate validity dates, SAN count, self-signed-ness), or (b)
derived purely from the graph's own structure (degree counts) — never from
a phishing label, a suspicious-neighbour count computed from severity, or
any post-hoc classifier output.

TEMPORAL FILTERING
====================
`encode_graph(graph, reference_time)` keeps a node or edge only when its
`first_seen` is known and at or before `reference_time` — see
`is_observed_by`. Anything with `first_seen is None` is *excluded*: this
function reconstructs what was provably knowable at a past instant, and an
entity carrying no observation date proves nothing about that instant.
Admitting it would let evidence of unknown vintage sit in a historical
reconstruction indistinguishable from evidence that genuinely predates it.

That exclusion applies to historical reconstruction only. The live
investigation graph is built by `GraphBuilder.build`, which never calls
`is_observed_by`, so an entity whose provider reported no observation time
still appears normally in the current graph and the API response.

This is still not perfect temporal fidelity, and does not claim to be: the
subject domain node's own `first_seen` is set to "when the graph was built"
(see `GraphBuilder.build`), and several enrichment-derived fields don't yet
carry per-observation timestamps precise enough for exact historical
replay. What changed is the direction of the residual error — an unknown
timestamp now shrinks the historical graph rather than silently enlarging
it. Missing timestamps are never backfilled with a substitute instant;
unknown stays unknown. See `tests/ml/test_temporal_leakage.py` and
`backend/README.md`.
"""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from datetime import datetime, timedelta

from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.models import InfrastructureEdge, InfrastructureGraph, InfrastructureNode
from ml.graphsage.errors import GraphSAGEError, GraphSAGEErrorCode

# Order matters: this is the one-hot index assignment. Stable and never
# reordered — reordering would silently invalidate any saved checkpoint's
# learned weights for the node-type slots.
NODE_TYPE_ORDER: tuple[NodeType, ...] = (
    NodeType.DOMAIN,
    NodeType.IP,
    NodeType.ASN,
    NodeType.REGISTRAR,
    NodeType.NAMESERVER,
    NodeType.TLS_CERTIFICATE,
)

# Likewise stable — the model's edge-type embedding table is sized and
# indexed against this exact order.
EDGE_TYPE_ORDER: tuple[EdgeType, ...] = (
    EdgeType.RESOLVES_TO,
    EdgeType.ANNOUNCED_BY,
    EdgeType.REGISTERED_WITH,
    EdgeType.DELEGATED_TO,
    EdgeType.PRESENTS_CERT,
    EdgeType.SHARES_SAN,
    EdgeType.STRUCTURALLY_IDENTICAL_TO,
    # Appended, never inserted: every index above is baked into the embedding
    # table of any already-trained checkpoint, so a new edge type can only
    # ever go on the end. Existing models are unaffected — they simply never
    # saw this type during training, which is the honest state of affairs.
    EdgeType.OBSERVED_IN_CT,
)

NODE_DENSE_FEATURE_NAMES: tuple[str, ...] = (
    *(f"node_type_{t.value}" for t in NODE_TYPE_ORDER),
    "is_subject",
    "hostname_length_scaled",
    "label_count_scaled",
    "subdomain_depth_scaled",
    "is_punycode",
    "has_first_seen",
    "observation_age_days_scaled",
    "has_domain_age",
    "domain_age_days_scaled",
    "resolves_to_out_degree_scaled",
    "delegated_to_out_degree_scaled",
    "resolves_to_in_degree_scaled",
    "is_ipv6",
    "has_prefix",
    "prefix_length_scaled",
    "has_cert_validity",
    "cert_age_days_scaled",
    "cert_validity_duration_days_scaled",
    "cert_san_count_scaled",
    "is_self_signed",
    "shares_suffix_with_target",
)

NODE_DENSE_FEATURE_DIM = len(NODE_DENSE_FEATURE_NAMES)

DEFAULT_HASH_BUCKETS = 256


@dataclass(frozen=True)
class NodeFeatureVector:
    node_id: str
    node_type: NodeType
    dense: tuple[float, ...]
    asn_bucket: int
    asn_org_bucket: int
    registrar_bucket: int
    issuer_bucket: int

    def __post_init__(self) -> None:
        # An internal invariant (this class is only ever constructed by
        # GraphFeatureEncoder, always with a full-width vector) — not a
        # user-facing input-validation error, so a plain assertion rather
        # than a GraphSAGEError is the honest signal here.
        if len(self.dense) != NODE_DENSE_FEATURE_DIM:
            raise AssertionError(
                f"dense feature vector for '{self.node_id}' has {len(self.dense)} entries, expected {NODE_DENSE_FEATURE_DIM}"
            )


@dataclass(frozen=True)
class EncodedEdge:
    source_index: int
    target_index: int
    edge_type: EdgeType


@dataclass(frozen=True)
class GraphEncodingContext:
    """A small, honest summary of what was actually encoded — useful for
    tests and for `GraphEmbeddingResult.metadata` (see `embedding.py`)."""

    node_count: int
    edge_count: int


@dataclass(frozen=True)
class EncodedGraph:
    """The output of `GraphFeatureEncoder.encode_graph` — plain Python,
    no tensors. `GraphSAGEInputBuilder` converts this into actual tensors."""

    node_ids: tuple[str, ...]
    features: tuple[NodeFeatureVector, ...]
    edges: tuple[EncodedEdge, ...]
    target_index: int
    reference_time: datetime
    context: GraphEncodingContext
    excluded_node_count: int = 0
    """Nodes dropped by the temporal filter — those first seen after
    `reference_time` *and* those with no known observation time at all.

    Named without "future" deliberately: it counted only future-dated
    entities when an unknown `first_seen` was admitted, and now covers both
    reasons an entity cannot be shown to have existed at `reference_time`.
    A name that still said "future" would misreport why a sample thinned."""

    excluded_edge_count: int = 0
    """Edges dropped by the temporal filter, for either reason above or
    because an endpoint was itself dropped."""


def _scale_count(value: float) -> float:
    """log1p-scaled, for unbounded counts (degree, SAN count, ...) so a
    handful of outliers can't dominate the feature's magnitude."""
    return math.log1p(max(value, 0.0))


def _scale_days(days: float) -> float:
    """log1p-scaled and roughly normalized against a year, for durations
    that can range from 0 to tens of thousands of days (domain age)."""
    return math.log1p(max(days, 0.0)) / math.log1p(365.0 * 20)


def _scale_length(value: float) -> float:
    return math.log1p(max(value, 0.0)) / math.log1p(63.0)  # 63 = max DNS label length


def _hash_bucket(value: str, num_buckets: int) -> int:
    """Deterministic across processes/machines — SHA-256, never the
    built-in `hash()` (randomized per-process; see module docstring)."""
    if not value:
        return 0
    digest = hashlib.sha256(value.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") % num_buckets


def _parse_iso(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _days_between(later: datetime, earlier: datetime) -> float:
    delta: timedelta = later - earlier
    return delta.total_seconds() / 86400.0


def is_observed_by(first_seen: datetime | None, reference_time: datetime) -> bool:
    """Whether an entity is *proven* to have been observable by `reference_time`.

    True only when `first_seen` is known and at or before `reference_time`.
    The boundary is inclusive: an entity first seen exactly at
    `reference_time` was observable then.

    An unknown `first_seen` returns **False**. This is the question this
    predicate actually answers — "can we prove this was observable at T" —
    and an entity with no observation time proves nothing. It used to return
    True, on the reasoning that an unknown timestamp is not evidence of a
    *future* observation. That is true but answers a different question: it
    made unknown time mean "present at every reference time in history",
    which is the strongest possible claim about an entity we have no
    observation date for, and it is silently wrong in the one direction that
    matters here. `graph_at_time` and `encode_graph` reconstruct what was
    knowable at a past instant so a model can be trained and evaluated on
    it; an entity of unknown vintage admitted into a 2020 reconstruction is
    indistinguishable from evidence that genuinely existed in 2020, and any
    leakage it carries is unattributable after the fact.

    Excluding it is the conservative direction: the cost is a smaller
    historical graph, which is visible in `TemporalFilterResult`'s exclusion
    counts and degrades a sample honestly. The cost of including it is
    contaminated training data that looks clean.

    This governs *historical reconstruction only*. It is not consulted when
    building the live graph for an investigation (`GraphBuilder.build` never
    calls it), so an entity whose provider did not report an observation
    time still appears normally in the current graph, the API response and
    the report. "In the current graph" and "proven observable at past time
    T" are different questions and this only answers the second.

    Public (not module-private) because it's the one canonical definition of
    "was this observed by time T" — `ml.dataset.temporal.graph_at_time`
    reuses it directly rather than re-deriving the same rule at the product
    graph layer, which would risk the two definitions drifting apart.
    """
    if first_seen is None:
        return False
    return first_seen <= reference_time


def _is_punycode_hostname(hostname: str) -> bool:
    return any(label.startswith("xn--") for label in hostname.split("."))


def _registrable_suffix(hostname: str, depth: int = 2) -> str:
    """A simple, non-PSL-aware approximation of "the last `depth` labels" —
    used only for the nameserver/target suffix comparison, never for graph
    identity (see `domain.infrastructure.canonicalize` for the real,
    PSL-unaware-but-documented canonicalization used there)."""
    labels = hostname.split(".")
    return ".".join(labels[-depth:]) if len(labels) >= depth else hostname


class GraphFeatureEncoder:
    def __init__(self, *, hash_buckets: int = DEFAULT_HASH_BUCKETS) -> None:
        self._hash_buckets = hash_buckets

    def encode_graph(self, graph: InfrastructureGraph, reference_time: datetime) -> EncodedGraph:
        """Encode `graph` as of `reference_time`. Raises `GraphSAGEError`
        if the graph has no nodes (as of `reference_time`) or no identifiable
        target node — see `errors.py`."""
        visible_nodes = [n for n in graph.nodes if is_observed_by(n.first_seen, reference_time)]
        excluded_node_count = len(graph.nodes) - len(visible_nodes)
        if not visible_nodes:
            raise GraphSAGEError(GraphSAGEErrorCode.EMPTY_GRAPH, "graph has no nodes as of the given reference_time")

        visible_ids = {n.id for n in visible_nodes}
        visible_edges = [
            e
            for e in graph.edges
            if is_observed_by(e.first_seen, reference_time) and e.source in visible_ids and e.target in visible_ids
        ]
        excluded_edge_count = len(graph.edges) - len(visible_edges)

        target_node = next((n for n in visible_nodes if n.is_subject), None)
        if target_node is None:
            raise GraphSAGEError(
                GraphSAGEErrorCode.TARGET_NOT_IN_GRAPH,
                "no subject node is visible as of the given reference_time",
            )

        node_ids = tuple(n.id for n in visible_nodes)
        index_of = {node_id: i for i, node_id in enumerate(node_ids)}

        degree = _DegreeCounts.compute(visible_nodes, visible_edges)

        target_hostname = target_node.metadata.get("canonical_domain") or target_node.label
        features = tuple(
            self._encode_node(node, reference_time, degree, target_hostname=str(target_hostname))
            for node in visible_nodes
        )

        encoded_edges = tuple(
            EncodedEdge(source_index=index_of[e.source], target_index=index_of[e.target], edge_type=e.type)
            for e in visible_edges
        )

        return EncodedGraph(
            node_ids=node_ids,
            features=features,
            edges=encoded_edges,
            target_index=index_of[target_node.id],
            reference_time=reference_time,
            excluded_node_count=excluded_node_count,
            excluded_edge_count=excluded_edge_count,
            context=GraphEncodingContext(node_count=len(visible_nodes), edge_count=len(visible_edges)),
        )

    def _encode_node(
        self,
        node: InfrastructureNode,
        reference_time: datetime,
        degree: _DegreeCounts,
        *,
        target_hostname: str,
    ) -> NodeFeatureVector:
        dense = [0.0] * NODE_DENSE_FEATURE_DIM
        slot = {name: i for i, name in enumerate(NODE_DENSE_FEATURE_NAMES)}

        type_index = NODE_TYPE_ORDER.index(node.type)
        dense[type_index] = 1.0
        dense[slot["is_subject"]] = 1.0 if node.is_subject else 0.0

        if node.first_seen is not None:
            dense[slot["has_first_seen"]] = 1.0
            dense[slot["observation_age_days_scaled"]] = _scale_days(_days_between(reference_time, node.first_seen))

        hostname = str(node.metadata.get("canonical_domain") or node.label)
        if node.type in (NodeType.DOMAIN, NodeType.NAMESERVER):
            labels = [label for label in hostname.split(".") if label]
            dense[slot["hostname_length_scaled"]] = _scale_length(len(hostname))
            dense[slot["label_count_scaled"]] = _scale_count(len(labels))
            dense[slot["subdomain_depth_scaled"]] = _scale_count(max(0, len(labels) - 2))
            dense[slot["is_punycode"]] = 1.0 if _is_punycode_hostname(hostname) else 0.0

        if node.type is NodeType.DOMAIN:
            domain_age = node.metadata.get("domain_age_days")
            if isinstance(domain_age, (int, float)):
                dense[slot["has_domain_age"]] = 1.0
                dense[slot["domain_age_days_scaled"]] = _scale_days(float(domain_age))
            dense[slot["resolves_to_out_degree_scaled"]] = _scale_count(degree.resolves_to_out.get(node.id, 0))
            dense[slot["delegated_to_out_degree_scaled"]] = _scale_count(degree.delegated_to_out.get(node.id, 0))

        if node.type is NodeType.IP:
            dense[slot["resolves_to_in_degree_scaled"]] = _scale_count(degree.resolves_to_in.get(node.id, 0))
            address = str(node.metadata.get("address") or node.label)
            dense[slot["is_ipv6"]] = 1.0 if ":" in address else 0.0

        if node.type is NodeType.ASN:
            prefix = node.metadata.get("prefix")
            if isinstance(prefix, str) and "/" in prefix:
                dense[slot["has_prefix"]] = 1.0
                try:
                    prefix_length = float(prefix.rsplit("/", 1)[-1])
                except ValueError:
                    prefix_length = 0.0
                dense[slot["prefix_length_scaled"]] = prefix_length / 128.0  # /128 is the longest possible (IPv6)

        if node.type is NodeType.TLS_CERTIFICATE:
            issued_at = _parse_iso(node.metadata.get("issued_at"))
            expires_at = _parse_iso(node.metadata.get("expires_at"))
            if issued_at is not None and expires_at is not None:
                dense[slot["has_cert_validity"]] = 1.0
                dense[slot["cert_age_days_scaled"]] = _scale_days(_days_between(reference_time, issued_at))
                dense[slot["cert_validity_duration_days_scaled"]] = _scale_days(_days_between(expires_at, issued_at))
            san_names = node.metadata.get("san_names")
            if isinstance(san_names, list):
                dense[slot["cert_san_count_scaled"]] = _scale_count(len(san_names))
            is_self_signed = node.metadata.get("is_self_signed")
            if isinstance(is_self_signed, bool):
                dense[slot["is_self_signed"]] = 1.0 if is_self_signed else 0.0

        if node.type is NodeType.NAMESERVER:
            dense[slot["shares_suffix_with_target"]] = (
                1.0 if _registrable_suffix(hostname) == _registrable_suffix(target_hostname) else 0.0
            )

        return NodeFeatureVector(
            node_id=node.id,
            node_type=node.type,
            dense=tuple(dense),
            asn_bucket=_hash_bucket(str(node.metadata.get("asn", "")), self._hash_buckets)
            if node.type is NodeType.ASN
            else 0,
            asn_org_bucket=_hash_bucket(str(node.metadata.get("organization", "")), self._hash_buckets)
            if node.type is NodeType.ASN
            else 0,
            registrar_bucket=_hash_bucket(
                str(node.metadata.get("registrar_id") or node.label), self._hash_buckets
            )
            if node.type is NodeType.REGISTRAR
            else 0,
            issuer_bucket=_hash_bucket(str(node.metadata.get("issuer", "")), self._hash_buckets)
            if node.type is NodeType.TLS_CERTIFICATE
            else 0,
        )


@dataclass
class _DegreeCounts:
    resolves_to_out: dict[str, int]
    delegated_to_out: dict[str, int]
    resolves_to_in: dict[str, int]

    @staticmethod
    def compute(nodes: list[InfrastructureNode], edges: list[InfrastructureEdge]) -> _DegreeCounts:
        resolves_to_out: dict[str, int] = {}
        delegated_to_out: dict[str, int] = {}
        resolves_to_in: dict[str, int] = {}
        for edge in edges:
            if edge.type is EdgeType.RESOLVES_TO:
                resolves_to_out[edge.source] = resolves_to_out.get(edge.source, 0) + 1
                resolves_to_in[edge.target] = resolves_to_in.get(edge.target, 0) + 1
            elif edge.type is EdgeType.DELEGATED_TO:
                delegated_to_out[edge.source] = delegated_to_out.get(edge.source, 0) + 1
        return _DegreeCounts(resolves_to_out, delegated_to_out, resolves_to_in)
