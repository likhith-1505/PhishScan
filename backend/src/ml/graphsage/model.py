"""The GraphSAGE model itself: genuinely inductive neighbourhood
aggregation (Hamilton, Ying & Leskovec, 2017), not a transductive GCN.

The distinction that matters here: a transductive GCN's parameters are tied
to a fixed adjacency structure computed over the *entire* training graph —
it fundamentally cannot produce a representation for a node it didn't see
during training without retraining. GraphSAGE instead learns aggregation
*functions* (this module's `TypedSAGEConv` layers) that combine a node's
own features with its neighbours' features. Those functions are the same
regardless of which specific nodes they're applied to, so at inference time
they can run on a domain — and its neighbours — that never appeared in
training at all. That's the entire premise this milestone's cold-start
test (`tests/ml/test_inference.py`) exists to verify.

Heterogeneous graph handling: this project chose "homogeneous message
passing with explicit node/edge type encodings" (option A in the milestone
spec) over a fully heterogeneous architecture (separate weight matrices per
relation type, `HeteroConv`-style). Node type is a one-hot block in every
node's dense feature vector (see `features.py`); edge type is preserved
through message passing via a learned per-edge-type embedding added to
every message (`TypedSAGEConv.message`). This is simpler to implement,
test, and reason about than a fully heterogeneous stack, and defensible for
this graph's size and type cardinality (6 node types, 7 edge types) — see
`backend/README.md` for the full rationale.
"""

from __future__ import annotations

from dataclasses import dataclass

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.nn import MessagePassing

from ml.graphsage.errors import GraphSAGEError, GraphSAGEErrorCode
from ml.graphsage.features import DEFAULT_HASH_BUCKETS, EDGE_TYPE_ORDER, NODE_DENSE_FEATURE_DIM
from ml.graphsage.input_builder import GraphSAGEInput
from ml.graphsage.sampling import sample_neighbors


@dataclass(frozen=True)
class GraphSAGEConfig:
    """Architectural configuration — deliberately not hyperparameter-tuned
    (see this package's `__init__.py`); these are reasonable defaults for a
    correct baseline, not the product of any search.

    `hash_buckets` must match whatever `GraphFeatureEncoder` was configured
    with for the same model — `GraphSAGETrainer` and `GraphSAGEInferenceService`
    both construct the encoder and the model from this one config so the two
    can never drift apart.
    """

    num_layers: int = 2
    fanout_per_layer: tuple[int, ...] = (10, 10)
    hidden_dimension: int = 32
    embedding_dimension: int = 16
    categorical_embedding_dim: int = 8
    hash_buckets: int = DEFAULT_HASH_BUCKETS
    node_feature_dim: int = NODE_DENSE_FEATURE_DIM
    num_edge_types: int = len(EDGE_TYPE_ORDER)
    seed: int = 1337

    def __post_init__(self) -> None:
        if len(self.fanout_per_layer) != self.num_layers:
            raise GraphSAGEError(
                GraphSAGEErrorCode.CONFIG_MISMATCH,
                f"fanout_per_layer has {len(self.fanout_per_layer)} entries but num_layers is {self.num_layers}",
            )
        if self.num_layers < 1:
            raise GraphSAGEError(GraphSAGEErrorCode.CONFIG_MISMATCH, "num_layers must be at least 1")

    @property
    def input_dimension(self) -> int:
        return self.node_feature_dim + 4 * self.categorical_embedding_dim


class TypedSAGEConv(MessagePassing):  # type: ignore[misc]  # torch_geometric ships no type stubs; MessagePassing resolves to Any
    """One GraphSAGE aggregation layer: for every node, combine its own
    (transformed) features with a *permutation-invariant* aggregation
    (mean) of its neighbours' features, each neighbour's message additively
    modulated by a learned embedding of the edge type connecting it — this
    is how edge-type information survives message passing (spec section 7's
    explicit requirement) without a fully heterogeneous architecture.

    "Permutation-invariant" here means: the aggregated neighbour
    representation does not depend on the order edges happen to appear in
    `edge_index` — mean aggregation over a set is order-independent by
    construction, which is what makes this a valid *set* aggregator over an
    unordered neighbourhood rather than a sequence model over an arbitrary
    edge ordering.
    """

    def __init__(self, in_dim: int, out_dim: int, num_edge_types: int) -> None:
        super().__init__(aggr="mean")
        self.edge_type_embedding = nn.Embedding(num_edge_types, in_dim)
        self.lin_self = nn.Linear(in_dim, out_dim)
        self.lin_neighbor = nn.Linear(in_dim, out_dim)

    def forward(self, x: torch.Tensor, edge_index: torch.Tensor, edge_type: torch.Tensor) -> torch.Tensor:
        neighbor_agg = self.propagate(edge_index, x=x, edge_type=edge_type, size=(x.shape[0], x.shape[0]))
        return F.relu(self.lin_self(x) + self.lin_neighbor(neighbor_agg))

    def message(self, x_j: torch.Tensor, edge_type: torch.Tensor) -> torch.Tensor:
        return x_j + self.edge_type_embedding(edge_type)  # type: ignore[no-any-return]  # same untyped-base fallout as above


class GraphSAGE(nn.Module):
    """The multi-layer GraphSAGE stack.

    Does not seed any RNG itself — parameter initialization uses whatever
    the global PyTorch RNG state is at construction time. Callers that need
    reproducible weights call `ml.graphsage.seeding.seed_everything(seed)`
    *before* constructing a `GraphSAGE`, the same way `GraphSAGETrainer` and
    every test in `tests/ml/` do. A model silently reseeding global state in
    its own constructor would be a surprising side effect for any caller
    that had already seeded things for its own purposes (e.g. sampling).
    """

    def __init__(self, config: GraphSAGEConfig) -> None:
        super().__init__()
        self.config = config

        self.asn_embedding = nn.Embedding(config.hash_buckets, config.categorical_embedding_dim)
        self.asn_org_embedding = nn.Embedding(config.hash_buckets, config.categorical_embedding_dim)
        self.registrar_embedding = nn.Embedding(config.hash_buckets, config.categorical_embedding_dim)
        self.issuer_embedding = nn.Embedding(config.hash_buckets, config.categorical_embedding_dim)

        dims = (
            [config.input_dimension]
            + [config.hidden_dimension] * (config.num_layers - 1)
            + [config.embedding_dimension]
        )
        self.layers = nn.ModuleList(
            [TypedSAGEConv(dims[i], dims[i + 1], config.num_edge_types) for i in range(config.num_layers)]
        )

    def _initial_features(self, graph_input: GraphSAGEInput) -> torch.Tensor:
        return torch.cat(
            [
                graph_input.x,
                self.asn_embedding(graph_input.asn_bucket),
                self.asn_org_embedding(graph_input.asn_org_bucket),
                self.registrar_embedding(graph_input.registrar_bucket),
                self.issuer_embedding(graph_input.issuer_bucket),
            ],
            dim=-1,
        )

    def forward(
        self,
        graph_input: GraphSAGEInput,
        *,
        sample: bool = True,
        generator: torch.Generator | None = None,
    ) -> torch.Tensor:
        """Embeddings for every node, `[num_nodes, embedding_dimension]`.

        `sample=True` (the default) applies bounded neighbour sampling per
        layer via `sampling.sample_neighbors`, using a generator seeded from
        `config.seed` when `generator` isn't supplied — so two calls with
        the same input and no explicit generator are deterministic (the
        right default for inference). Pass an explicit, epoch-varying
        `generator` for stochastic sampling during training.
        """
        h = self._initial_features(graph_input)
        edge_index, edge_type = graph_input.edge_index, graph_input.edge_type

        for layer_idx, layer in enumerate(self.layers):
            if sample:
                fanout = self.config.fanout_per_layer[layer_idx]
                layer_generator = generator or torch.Generator().manual_seed(self.config.seed + layer_idx)
                layer_edge_index, layer_edge_type = sample_neighbors(
                    edge_index, edge_type, num_nodes=h.shape[0], fanout=fanout, generator=layer_generator
                )
            else:
                layer_edge_index, layer_edge_type = edge_index, edge_type
            h = layer(h, layer_edge_index, layer_edge_type)

        return h

    def embed_target(
        self,
        graph_input: GraphSAGEInput,
        *,
        sample: bool = True,
        generator: torch.Generator | None = None,
    ) -> torch.Tensor:
        """The primary output of this milestone: a single node's embedding,
        `[embedding_dimension]` — the investigation's target domain."""
        embeddings = self.forward(graph_input, sample=sample, generator=generator)
        return embeddings[graph_input.target_index]
