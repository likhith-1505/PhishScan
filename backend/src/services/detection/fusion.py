"""The fusion boundary: combines the semantic and graph signals into one verdict.

This is the sparse-context-aware gate the rest of the pipeline exists to
feed: `graph_weight` is scaled down when `GraphContext.strength` is
`LIMITED`, so a domain we simply haven't observed much infrastructure for
doesn't get an artificially confident graph-driven verdict. The weights
are never fixed at 0.5/0.5 — see `_CONTEXT_MULTIPLIER` below.

`MockFusionDetector` is a deterministic, documented formula, not a trained
fusion model.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from domain.investigation.enums import Classification, GraphContextStrength
from domain.models.detection import FusionResult, GraphContext, GraphSignal, SemanticSignal

_BASE_GRAPH_WEIGHT = 0.5
_MIN_GRAPH_WEIGHT = 0.15
_MAX_GRAPH_WEIGHT = 0.85

# How much of the base graph weight survives at each context strength — the
# weaker the observed infrastructure context, the less the graph signal is
# trusted relative to the semantic signal.
_CONTEXT_MULTIPLIER: dict[GraphContextStrength, float] = {
    GraphContextStrength.LIMITED: 0.35,
    GraphContextStrength.MODERATE: 0.7,
    GraphContextStrength.RICH: 1.0,
}

_PHISHING_THRESHOLD = 65.0
_SUSPICIOUS_THRESHOLD = 35.0


class FusionDetector(ABC):
    @abstractmethod
    async def predict(
        self, semantic: SemanticSignal, graph: GraphSignal, context: GraphContext
    ) -> FusionResult:
        """Combine `semantic` and `graph` into a single risk score, confidence, and classification."""
        raise NotImplementedError


class MockFusionDetector(FusionDetector):
    async def predict(
        self, semantic: SemanticSignal, graph: GraphSignal, context: GraphContext
    ) -> FusionResult:
        graph_weight = _BASE_GRAPH_WEIGHT * _CONTEXT_MULTIPLIER[context.strength]
        graph_weight = max(_MIN_GRAPH_WEIGHT, min(_MAX_GRAPH_WEIGHT, graph_weight))
        semantic_weight = 1.0 - graph_weight

        risk_score = (semantic.score * semantic_weight) + (graph.score * graph_weight)
        confidence = (semantic.confidence * semantic_weight) + (graph.confidence * graph_weight)

        if risk_score >= _PHISHING_THRESHOLD:
            classification = Classification.PHISHING
        elif risk_score >= _SUSPICIOUS_THRESHOLD:
            classification = Classification.SUSPICIOUS
        else:
            classification = Classification.LEGITIMATE

        return FusionResult(
            classification=classification,
            risk_score=round(risk_score, 2),
            confidence=round(confidence, 2),
            semantic_weight=round(semantic_weight, 4),
            graph_weight=round(graph_weight, 4),
        )
