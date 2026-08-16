"""`GraphEmbeddingResult` — the milestone's primary output shape.

Deliberately a Pydantic model (frozen, like every other domain-facing
result in this backend) even though it lives in the ML layer: it's the
boundary artifact `GraphSAGEInferenceService` hands back, and nothing
downstream of it should have to know it came from a `torch.Tensor`.

Naming, per the milestone spec: the embedding is never called or treated as
a "confidence". `graph_context_strength` is the same graph-context concept
`services/graph/context.py::GraphContextCalculator` already computes for
the product pipeline — reused here rather than reinvented, computed from
the same `InfrastructureGraph` this embedding was produced from. This
milestone does not produce a phishing probability; see this package's
`__init__.py` for exactly what's in and out of scope.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class GraphEmbeddingResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    target_node_id: str
    embedding: list[float]
    graph_context_strength: float = Field(ge=0, le=1)
    reference_time: datetime
    metadata: dict[str, Any] = Field(default_factory=dict)
    """Non-authoritative, for observability/debugging — e.g. node_count,
    edge_count, excluded_future_node_count, model config summary. Never
    parsed by anything downstream; see `inference.py` for exactly what's
    populated here."""
