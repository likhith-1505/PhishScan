"""The graph-model boundary: reads infrastructure relationships, nothing else.

`MockGraphDetector` derives its score from the actual graph it's given
(how many neighbours look suspicious, whether the certificate is
self-signed) rather than reusing the semantic profile — it's still a
fabricated mock, but it is at least a function of graph structure, the way
a real graph model would be. See `services/graph/context.py` for
`GraphContext`, which this also folds into its confidence.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from domain.infrastructure.enums import NodeType
from domain.infrastructure.models import InfrastructureGraph
from domain.investigation.enums import SignalSeverity
from domain.models.detection import GraphContext, GraphSignal, SignalFeature
from mocks.seed import seed_for

_SUSPICIOUS_OR_WORSE = (SignalSeverity.SUSPICIOUS, SignalSeverity.HIGH_RISK, SignalSeverity.CRITICAL)


class GraphDetector(ABC):
    @abstractmethod
    async def predict(self, hostname: str, graph: InfrastructureGraph, context: GraphContext) -> GraphSignal:
        """Score `graph`'s structure around the subject domain."""
        raise NotImplementedError


class MockGraphDetector(GraphDetector):
    async def predict(self, hostname: str, graph: InfrastructureGraph, context: GraphContext) -> GraphSignal:
        suspicious_neighbours = sum(
            1 for node in graph.nodes if not node.is_subject and node.severity in _SUSPICIOUS_OR_WORSE
        )
        certificate_node = next((n for n in graph.nodes if n.type == NodeType.TLS_CERTIFICATE), None)
        self_signed = certificate_node is not None and certificate_node.severity == SignalSeverity.HIGH_RISK

        seed = seed_for(f"graph:{hostname}")
        score = 8.0 + (suspicious_neighbours * 12) + (20 if self_signed else 0)
        score += (seed % 15) - 7
        score = max(0.0, min(100.0, score))
        confidence = min(97.0, 55 + ((seed >> 2) % 40))

        features = [
            SignalFeature(name="suspicious_neighbours", value=str(suspicious_neighbours)),
            SignalFeature(name="self_signed_certificate", value=str(self_signed).lower()),
            SignalFeature(name="known_related_domains", value=str(context.known_related_domains)),
        ]

        return GraphSignal(score=score, confidence=confidence, context_strength=context.strength, features=features)
