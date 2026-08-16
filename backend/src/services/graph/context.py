"""Computes `GraphContext` — how much infrastructure context a graph actually contains.

Foundational to a future sparse-context-aware fusion gate (see
`domain.models.detection.GraphContext` and `services.detection.fusion`):
`strength` says how much there was to look at, never how safe the result
is. The thresholds below are a simple, documented heuristic — not a
calibrated statistic — and are the kind of thing a real implementation
would tune against labeled data.
"""

from __future__ import annotations

from domain.infrastructure.enums import NodeType
from domain.infrastructure.models import InfrastructureGraph
from domain.investigation.enums import GraphContextStrength
from domain.models.detection import GraphContext

_LIMITED_EDGE_THRESHOLD = 4
_MODERATE_EDGE_THRESHOLD = 6


def _strength_for(edge_count: int) -> GraphContextStrength:
    if edge_count < _LIMITED_EDGE_THRESHOLD:
        return GraphContextStrength.LIMITED
    if edge_count < _MODERATE_EDGE_THRESHOLD:
        return GraphContextStrength.MODERATE
    return GraphContextStrength.RICH


def _numeric_strength_for(edge_count: int) -> float:
    """`strength` as a normalized float in [0, 1] instead of a bucket.

    Deliberately the simplest thing that's monotonic and matches the same
    `_MODERATE_EDGE_THRESHOLD` the categorical bucket uses: 0 edges -> 0.0,
    `_MODERATE_EDGE_THRESHOLD` or more edges -> 1.0, linear in between. Not
    a calibrated statistic — see the module docstring — and not prediction
    confidence; it exists purely so a numeric consumer (a future GraphSAGE
    input, most concretely) doesn't have to re-derive a number from the
    categorical bucket itself.
    """
    if _MODERATE_EDGE_THRESHOLD <= 0:
        return 0.0
    return round(min(1.0, edge_count / _MODERATE_EDGE_THRESHOLD), 4)


class GraphContextCalculator:
    def calculate(self, graph: InfrastructureGraph, subject_node_id: str) -> GraphContext:
        node_count = len(graph.nodes)
        edge_count = len(graph.edges)

        neighbour_ids = {
            edge.target if edge.source == subject_node_id else edge.source
            for edge in graph.edges
            if edge.source == subject_node_id or edge.target == subject_node_id
        }
        target_degree = sum(
            1 for edge in graph.edges if edge.source == subject_node_id or edge.target == subject_node_id
        )
        neighbour_count = len(neighbour_ids)
        neighbourhood_density = neighbour_count / max(node_count - 1, 1)

        known_related_domains = sum(
            1 for node in graph.nodes if node.type == NodeType.DOMAIN and not node.is_subject
        )

        return GraphContext(
            node_count=node_count,
            edge_count=edge_count,
            target_degree=target_degree,
            neighbour_count=neighbour_count,
            neighbourhood_density=round(neighbourhood_density, 4),
            known_related_domains=known_related_domains,
            strength=_strength_for(edge_count),
            graph_context_strength=_numeric_strength_for(edge_count),
        )
