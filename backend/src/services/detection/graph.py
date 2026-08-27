"""The graph-detector boundary: reads infrastructure relationships, nothing else.

`StructuralGraphDetector` counts facts that are actually present in the graph
it is given. It is not a learned graph model — GraphSAGE exists in `ml/` as an
architecture with no trained checkpoint, and nothing here pretends otherwise.

The previous implementation added `(seed % 15) - 7` of hash-derived noise to
the score and reported a `confidence` of `55 + ((seed >> 2) % 40)`. Both are
gone: a structural count is exactly as certain as the graph it counted, and
inventing a spread around it made the number look like a prediction.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from domain.infrastructure.enums import NodeType
from domain.infrastructure.models import InfrastructureGraph
from domain.investigation.enums import GraphEvaluationState, SignalSeverity
from domain.models.detection import GraphContext, GraphSignal, SignalFeature

_SUSPICIOUS_OR_WORSE = (SignalSeverity.SUSPICIOUS, SignalSeverity.HIGH_RISK, SignalSeverity.CRITICAL)

# Each independently-flagged neighbour contributes this much. Hand-chosen, not
# calibrated; capped so that graph *breadth* alone cannot saturate the score —
# a certificate covering many domains is an organisational fact, not a risk
# gradient, which is how wikipedia.org and microsoft.com previously reached 100.
_PER_SUSPICIOUS_NEIGHBOUR = 12.0
_MAX_NEIGHBOUR_CONTRIBUTION = 48.0
_SELF_SIGNED_WEIGHT = 20.0


class GraphDetector(ABC):
    @abstractmethod
    async def predict(self, hostname: str, graph: InfrastructureGraph, context: GraphContext) -> GraphSignal:
        """Score `graph`'s structure around the subject domain."""
        raise NotImplementedError


class StructuralGraphDetector(GraphDetector):
    """Counts flagged structure in the observed graph. No model, no randomness."""

    async def predict(self, hostname: str, graph: InfrastructureGraph, context: GraphContext) -> GraphSignal:
        del hostname  # the score is a property of the graph, not of the name

        # Whether there was anything to assess, decided from the graph's own
        # contents rather than from the score: a graph holding only the
        # submitted target has no observed infrastructure in it, so the 0.0
        # below is the absence of an assessment rather than the result of one.
        # Read from node membership, never inferred from `score == 0` — that
        # inference is exactly the ambiguity this state exists to remove.
        observed_infrastructure = [node for node in graph.nodes if not node.is_subject]
        evaluation_state = (
            GraphEvaluationState.EVALUATED
            if observed_infrastructure
            else GraphEvaluationState.NO_OBSERVED_INFRASTRUCTURE
        )

        # Certificate nodes are excluded: the only severity `GraphBuilder`
        # ever assigns is `HIGH_RISK` on a *self-signed certificate* node
        # (SAN-sibling domains deliberately carry none — see
        # `tests/test_detection_false_positives.py`), so counting them here
        # scored one self-signed certificate twice, once as a "suspicious
        # neighbour" and again under `self_signed` below: 12 + 20 = 32 points
        # for a single observation. Worse, the same certificate observed both
        # live and in a CT log is two nodes, which pushed it to 24 + 20 = 44
        # — a provider seeing the certificate twice raised the domain's risk.
        # `self_signed` already carries this signal at its own documented
        # weight; this term is about independently-flagged *neighbours*, which
        # is what `_PER_SUSPICIOUS_NEIGHBOUR` and the breadth cap below exist
        # for.
        suspicious_neighbours = sum(
            1
            for node in graph.nodes
            if not node.is_subject
            and node.type is not NodeType.TLS_CERTIFICATE
            and node.severity in _SUSPICIOUS_OR_WORSE
        )
        certificate_node = next(
            (n for n in graph.nodes if n.type == NodeType.TLS_CERTIFICATE and n.severity == SignalSeverity.HIGH_RISK),
            None,
        )
        self_signed = certificate_node is not None

        score = min(_MAX_NEIGHBOUR_CONTRIBUTION, suspicious_neighbours * _PER_SUSPICIOUS_NEIGHBOUR)
        if self_signed:
            score += _SELF_SIGNED_WEIGHT
        score = max(0.0, min(100.0, score))

        features = [
            SignalFeature(name="suspicious_neighbours", value=str(suspicious_neighbours)),
            SignalFeature(name="self_signed_certificate", value=str(self_signed).lower()),
            SignalFeature(name="known_related_domains", value=str(context.known_related_domains)),
        ]

        # No confidence, for the same reason as the semantic detector: a count
        # of observed structure carries no calibrated probability.
        return GraphSignal(
            score=score,
            confidence=None,
            context_strength=context.strength,
            evaluation_state=evaluation_state,
            features=features,
        )
