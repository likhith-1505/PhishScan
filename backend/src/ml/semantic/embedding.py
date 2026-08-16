"""`SemanticEmbeddingResult`/`SemanticPredictionResult` — this package's
boundary artifacts, mirroring `ml.graphsage.embedding.GraphEmbeddingResult`'s
shape and naming convention deliberately, so the two branches' outputs read
the same way even though nothing here imports anything from
`ml.graphsage`.

Per this milestone's spec: the classifier's raw sigmoid output is a
`semantic_probability`, never a "confidence" — calibration hasn't been
evaluated, so nothing here claims it.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class SemanticEmbeddingResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    url: str
    normalized_url: str
    """`NormalizedUrl.canonical` — see this package's `__init__.py` for
    exactly what that does and does not include."""
    embedding: list[float]
    truncated: bool
    original_length: int
    """Character length of `normalized_url` before any truncation — compare
    against the encoder's `max_sequence_length - 1` to see how much of a
    long URL was actually dropped."""


class SemanticPredictionResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    url: str
    normalized_url: str
    semantic_probability: float = Field(ge=0, le=1)
    truncated: bool
    original_length: int
    metadata: dict[str, object] = Field(default_factory=dict)
    """Non-authoritative, for observability — e.g. model config summary,
    inference duration. Never parsed by anything downstream."""
