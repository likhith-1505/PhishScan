from __future__ import annotations

from domain.investigation.enums import GraphContextStrength
from domain.models.detection import GraphContext, GraphSignal, SemanticSignal
from services.detection.fusion import MockFusionDetector


def _context(strength: GraphContextStrength) -> GraphContext:
    return GraphContext(
        node_count=5,
        edge_count=4,
        target_degree=4,
        neighbour_count=4,
        neighbourhood_density=0.5,
        known_related_domains=1,
        strength=strength,
    )


class TestMockFusionDetector:
    async def test_weights_always_sum_to_one(self) -> None:
        detector = MockFusionDetector()
        semantic = SemanticSignal(score=50, confidence=80, features=[])
        graph = GraphSignal(score=50, confidence=80, context_strength=GraphContextStrength.RICH, features=[])

        result = await detector.predict(semantic, graph, _context(GraphContextStrength.RICH))

        assert abs((result.semantic_weight + result.graph_weight) - 1.0) < 1e-9

    async def test_graph_weight_shrinks_as_context_weakens(self) -> None:
        detector = MockFusionDetector()
        semantic = SemanticSignal(score=50, confidence=80, features=[])
        graph = GraphSignal(score=50, confidence=80, context_strength=GraphContextStrength.RICH, features=[])

        rich = await detector.predict(semantic, graph, _context(GraphContextStrength.RICH))
        moderate = await detector.predict(semantic, graph, _context(GraphContextStrength.MODERATE))
        limited = await detector.predict(semantic, graph, _context(GraphContextStrength.LIMITED))

        assert rich.graph_weight > moderate.graph_weight > limited.graph_weight

    async def test_limited_context_still_keeps_a_nonzero_graph_weight(self) -> None:
        detector = MockFusionDetector()
        semantic = SemanticSignal(score=50, confidence=80, features=[])
        graph = GraphSignal(score=50, confidence=80, context_strength=GraphContextStrength.LIMITED, features=[])

        result = await detector.predict(semantic, graph, _context(GraphContextStrength.LIMITED))

        assert result.graph_weight > 0

    async def test_high_combined_score_classifies_as_phishing(self) -> None:
        detector = MockFusionDetector()
        semantic = SemanticSignal(score=95, confidence=90, features=[])
        graph = GraphSignal(score=95, confidence=90, context_strength=GraphContextStrength.RICH, features=[])

        result = await detector.predict(semantic, graph, _context(GraphContextStrength.RICH))

        assert result.classification.value == "phishing"

    async def test_low_combined_score_classifies_as_legitimate(self) -> None:
        detector = MockFusionDetector()
        semantic = SemanticSignal(score=5, confidence=90, features=[])
        graph = GraphSignal(score=5, confidence=90, context_strength=GraphContextStrength.RICH, features=[])

        result = await detector.predict(semantic, graph, _context(GraphContextStrength.RICH))

        assert result.classification.value == "legitimate"
