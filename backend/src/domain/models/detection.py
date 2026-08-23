"""Detection output models.

These are the shapes `SemanticDetector`, `GraphDetector`, and
`FusionDetector` produce. None of the numbers here are real model output in
this build — see `services/detection/*` for the mock implementations — but
the shapes are what a real detector would need to fill in.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from domain.investigation.enums import Classification, GraphContextStrength


class SignalFeature(BaseModel):
    """One named, raw feature reading behind a detector's score.

    Not yet a human-facing sentence — that's what `services.findings`
    turns evidence and features into.
    """

    model_config = ConfigDict(frozen=True)

    name: str
    value: str


class SemanticSignal(BaseModel):
    """Output of `SemanticDetector.predict()`."""

    model_config = ConfigDict(frozen=True)

    score: float = Field(ge=0, le=100)
    confidence: float | None = Field(default=None, ge=0, le=100)
    """`None` when the detector cannot honestly produce one.

    Every detector in this build is a deterministic rule set, and a rule set
    has no calibrated notion of how likely it is to be right. The previous
    implementations returned a number derived from a hash of the hostname,
    which the UI rendered as model confidence.
    """
    features: list[SignalFeature] = Field(default_factory=list)


class GraphContext(BaseModel):
    """Measurable properties of how much infrastructure context was available.

    Foundational to a future sparse-context-aware fusion gate. `strength` is
    the categorical bucket (limited/moderate/rich) the rest of the pipeline
    already keys off of (see `services.detection.fusion`); `graph_context_strength`
    is the same read expressed as a normalized float in [0, 1], for
    consumers — like a future GraphSAGE input — that want a number rather
    than a bucket. Neither one is a prediction confidence: both say how much
    there was to look at, never how safe the result is. See
    `services/graph/context.py` for the (simple, documented, deterministic)
    formula.
    """

    model_config = ConfigDict(frozen=True)

    node_count: int = Field(ge=0)
    edge_count: int = Field(ge=0)
    target_degree: int = Field(ge=0)
    neighbour_count: int = Field(ge=0)
    neighbourhood_density: float = Field(ge=0, le=1)
    known_related_domains: int = Field(ge=0)
    strength: GraphContextStrength
    graph_context_strength: float = Field(ge=0, le=1, default=0.0)


class GraphSignal(BaseModel):
    """Output of `GraphDetector.predict()`."""

    model_config = ConfigDict(frozen=True)

    score: float = Field(ge=0, le=100)
    confidence: float | None = Field(default=None, ge=0, le=100)
    """`None` when the detector cannot honestly produce one.

    Every detector in this build is a deterministic rule set, and a rule set
    has no calibrated notion of how likely it is to be right. The previous
    implementations returned a number derived from a hash of the hostname,
    which the UI rendered as model confidence.
    """
    context_strength: GraphContextStrength
    features: list[SignalFeature] = Field(default_factory=list)


class FusionResult(BaseModel):
    """Output of `FusionDetector.predict()` — the combined verdict.

    `semantic_weight` + `graph_weight` always sum to 1.0, but the split is
    not fixed at 0.5/0.5: a real fusion gate should down-weight the graph
    signal when graph context is sparse, which is why the weights are part
    of the result rather than a hard-coded constant in the caller.
    """

    model_config = ConfigDict(frozen=True)

    classification: Classification
    risk_score: float = Field(ge=0, le=100)
    confidence: float | None = Field(default=None, ge=0, le=100)
    """`None` when the detector cannot honestly produce one.

    Every detector in this build is a deterministic rule set, and a rule set
    has no calibrated notion of how likely it is to be right. The previous
    implementations returned a number derived from a hash of the hostname,
    which the UI rendered as model confidence.
    """
    semantic_weight: float = Field(ge=0, le=1)
    graph_weight: float = Field(ge=0, le=1)
