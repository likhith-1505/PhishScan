"""`GraphSAGEInferenceService` — produces a `GraphEmbeddingResult` for one
investigation's `InfrastructureGraph`.

This is the module boundary the milestone's cold-start requirement is
about: nothing here does a training-time lookup of the target node by ID.
Every call runs the full encode -> build -> forward pipeline from scratch
against whatever `InfrastructureGraph` it's given, so a domain that never
appeared anywhere during training produces an embedding exactly the same
way a domain that did — see `tests/ml/test_inference.py`'s cold-start test,
which is this project's actual proof of that property, not just a claim.

Not yet wired into `services/investigation/orchestrator.py` or the public
API — this milestone stops at the structural representation (see this
package's `__init__.py`). A future milestone fuses this with a semantic/URL
model; that integration is explicitly out of scope here.
"""

from __future__ import annotations

import time
from datetime import datetime
from typing import Any

import torch

from domain.infrastructure.models import InfrastructureGraph
from ml.graphsage.embedding import GraphEmbeddingResult
from ml.graphsage.errors import GraphSAGEError, GraphSAGEErrorCode
from ml.graphsage.features import GraphFeatureEncoder
from ml.graphsage.input_builder import GraphSAGEInputBuilder
from ml.graphsage.model import GraphSAGE, GraphSAGEConfig
from ml.graphsage.seeding import seed_everything
from services.graph.context import GraphContextCalculator


class GraphSAGEInferenceService:
    def __init__(
        self,
        *,
        config: GraphSAGEConfig | None = None,
        model: GraphSAGE | None = None,
        feature_encoder: GraphFeatureEncoder | None = None,
        input_builder: GraphSAGEInputBuilder | None = None,
    ) -> None:
        self._config = config or GraphSAGEConfig()
        self._feature_encoder = feature_encoder or GraphFeatureEncoder(hash_buckets=self._config.hash_buckets)
        self._input_builder = input_builder or GraphSAGEInputBuilder()
        self._default_model = model
        self._graph_context_calculator = GraphContextCalculator()

    def _resolve_model(self, model: GraphSAGE | None) -> GraphSAGE:
        if model is not None:
            return model
        if self._default_model is not None:
            return self._default_model
        # No trained checkpoint was provided anywhere — construct a freshly
        # initialized, deterministically seeded model rather than raising.
        # This is what keeps the service usable standalone in tests and in
        # any environment that hasn't loaded a real checkpoint (see
        # backend/README.md's "mock mode" note) — the embedding produced is
        # structurally valid but carries no learned signal until a trained
        # model is supplied.
        seed_everything(self._config.seed)
        self._default_model = GraphSAGE(self._config)
        return self._default_model

    def embed(
        self,
        graph: InfrastructureGraph,
        reference_time: datetime,
        *,
        model: GraphSAGE | None = None,
    ) -> GraphEmbeddingResult:
        started = time.monotonic()
        resolved_model = self._resolve_model(model)

        encoded = self._feature_encoder.encode_graph(graph, reference_time)
        graph_input = self._input_builder.build(encoded)

        resolved_model.eval()
        with torch.no_grad():
            embedding = resolved_model.embed_target(graph_input)

        target_node = next((node for node in graph.nodes if node.is_subject), None)
        if target_node is None:
            raise GraphSAGEError(GraphSAGEErrorCode.TARGET_NOT_IN_GRAPH, "graph has no subject node")

        # graph_context_strength is computed over the *full* product graph,
        # not the temporally-filtered view the tensors above were built
        # from — a deliberate simplification, not an oversight. See
        # backend/README.md's GraphSAGE section for why, and section 6's
        # "document the limitation rather than pretending the problem is
        # solved" this follows.
        context = self._graph_context_calculator.calculate(graph, target_node.id)

        duration_ms = round((time.monotonic() - started) * 1000, 2)
        metadata: dict[str, Any] = {
            "node_count": encoded.context.node_count,
            "edge_count": encoded.context.edge_count,
            "excluded_future_node_count": encoded.excluded_future_node_count,
            "excluded_future_edge_count": encoded.excluded_future_edge_count,
            "embedding_dimension": resolved_model.config.embedding_dimension,
            "num_layers": resolved_model.config.num_layers,
            "inference_duration_ms": duration_ms,
        }

        return GraphEmbeddingResult(
            target_node_id=encoded.node_ids[encoded.target_index],
            embedding=[float(v) for v in embedding.tolist()],
            graph_context_strength=context.graph_context_strength,
            reference_time=reference_time,
            metadata=metadata,
        )
