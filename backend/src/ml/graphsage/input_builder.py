"""`GraphSAGEInputBuilder`: the second half of the "clean adapters" boundary.

`ml.graphsage.features.GraphFeatureEncoder` produces plain Python
(`EncodedGraph`); this module is where `torch` is first imported, turning
that plain data into the tensors `model.py`'s `GraphSAGE` actually consumes.
Nothing upstream of this file (the product `InfrastructureGraph`, the
`GraphFeatureEncoder`) needs `torch` installed to be imported or tested.
"""

from __future__ import annotations

from dataclasses import dataclass

import torch

from ml.graphsage.errors import GraphSAGEError, GraphSAGEErrorCode
from ml.graphsage.features import EDGE_TYPE_ORDER, EncodedGraph

_EDGE_TYPE_INDEX = {edge_type: i for i, edge_type in enumerate(EDGE_TYPE_ORDER)}


@dataclass
class GraphSAGEInput:
    """Tensor-ready input for one graph. `node_ids` is kept alongside the
    tensors purely for traceability back to the product graph (e.g. logging,
    or mapping a returned per-node embedding back to a domain/IP/... by id)
    — it never influences the model's forward pass."""

    x: torch.Tensor
    """`[num_nodes, NODE_DENSE_FEATURE_DIM]`, float32."""
    edge_index: torch.Tensor
    """`[2, num_edges]`, int64 — COO format, row 0 is source, row 1 is target."""
    edge_type: torch.Tensor
    """`[num_edges]`, int64 — index into `features.EDGE_TYPE_ORDER`."""
    asn_bucket: torch.Tensor
    asn_org_bucket: torch.Tensor
    registrar_bucket: torch.Tensor
    issuer_bucket: torch.Tensor
    """Each `[num_nodes]`, int64 — hashed-categorical bucket indices, see `features.py`."""
    target_index: int
    node_ids: tuple[str, ...]

    @property
    def num_nodes(self) -> int:
        return self.x.shape[0]

    @property
    def num_edges(self) -> int:
        return self.edge_index.shape[1]


class GraphSAGEInputBuilder:
    def build(self, encoded: EncodedGraph) -> GraphSAGEInput:
        if not encoded.features:
            raise GraphSAGEError(GraphSAGEErrorCode.EMPTY_GRAPH, "encoded graph has no nodes")

        x = torch.tensor([f.dense for f in encoded.features], dtype=torch.float32)

        if encoded.edges:
            # Every relationship is emitted in BOTH directions.
            #
            # `TypedSAGEConv` is a `MessagePassing` module with PyG's default
            # `flow="source_to_target"`: `propagate` aggregates messages from
            # `edge_index[0]` into `edge_index[1]`, so a node only ever
            # receives from edges that *point at* it. Every relationship
            # `GraphBuilder` creates involving the investigation's subject
            # points away from it — `subject -> ip` (resolves_to),
            # `subject -> registrar`, `subject -> nameserver`,
            # `subject -> certificate` (presents_cert / observed_in_ct),
            # `subject -> sibling` (structurally_identical_to). The subject's
            # message-passing in-degree was therefore zero, at every layer
            # depth, so `embed_target` returned a pure function of the
            # subject node's *own* feature vector and the graph contributed
            # nothing at all.
            #
            # That was silent: the model trained, converged and produced
            # plausible metrics while being an MLP over the target's own
            # hostname features. A graph-vs-semantic modality comparison
            # built on it would not have been comparing what it claimed.
            # Verified by the regression test that accompanies this: two
            # graphs differing only in their certificate neighbour produced
            # bit-identical target embeddings.
            #
            # Emitting both directions is the standard GraphSAGE treatment of
            # a directed graph (`torch_geometric.utils.to_undirected`): the
            # relationships are directed *semantically*, but a neighbourhood
            # aggregator is defined over adjacency, and this is what makes
            # `TypedSAGEConv`'s own contract — "for every node, combine its
            # own features with an aggregation of its neighbours' features" —
            # actually hold for every node.
            #
            # The reverse copy carries the same `edge_type`, so orientation
            # is not distinguishable inside the type embedding. That is a
            # deliberate, documented limitation rather than an oversight:
            # separate forward/reverse types would double `num_edge_types`
            # and change the embedding table's shape, invalidating every
            # existing checkpoint, for a distinction nothing currently needs.
            sources = [e.source_index for e in encoded.edges]
            targets = [e.target_index for e in encoded.edges]
            types = [_EDGE_TYPE_INDEX[e.edge_type] for e in encoded.edges]
            edge_index = torch.tensor(
                [sources + targets, targets + sources],
                dtype=torch.long,
            )
            edge_type = torch.tensor(types + types, dtype=torch.long)
        else:
            # A zero-neighbour target is a valid, explicitly supported case
            # (see tests/ml/test_inference.py's sparse-graph tests) — an
            # empty edge_index of the right shape, not a special code path.
            edge_index = torch.zeros((2, 0), dtype=torch.long)
            edge_type = torch.zeros((0,), dtype=torch.long)

        return GraphSAGEInput(
            x=x,
            edge_index=edge_index,
            edge_type=edge_type,
            asn_bucket=torch.tensor([f.asn_bucket for f in encoded.features], dtype=torch.long),
            asn_org_bucket=torch.tensor([f.asn_org_bucket for f in encoded.features], dtype=torch.long),
            registrar_bucket=torch.tensor([f.registrar_bucket for f in encoded.features], dtype=torch.long),
            issuer_bucket=torch.tensor([f.issuer_bucket for f in encoded.features], dtype=torch.long),
            target_index=encoded.target_index,
            node_ids=encoded.node_ids,
        )
