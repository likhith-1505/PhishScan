from __future__ import annotations

from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.models import InfrastructureEdge, InfrastructureGraph, InfrastructureNode
from domain.investigation.enums import GraphContextStrength
from services.graph.context import GraphContextCalculator
from tests.conftest import TEST_PROVENANCE


def _node(node_id: str, node_type: NodeType = NodeType.DOMAIN, is_subject: bool = False) -> InfrastructureNode:
    return InfrastructureNode(provenance=TEST_PROVENANCE, id=node_id, type=node_type, label=node_id, is_subject=is_subject)


def _edge(edge_id: str, source: str, target: str, edge_type: EdgeType = EdgeType.RESOLVES_TO) -> InfrastructureEdge:
    return InfrastructureEdge(provenance=TEST_PROVENANCE, id=edge_id, source=source, target=target, type=edge_type)


class TestGraphContextCalculator:
    def test_bare_graph_has_zero_context(self) -> None:
        graph = InfrastructureGraph(nodes=[_node("domain", is_subject=True)], edges=[])

        context = GraphContextCalculator().calculate(graph, "domain")

        assert context.node_count == 1
        assert context.edge_count == 0
        assert context.target_degree == 0
        assert context.neighbour_count == 0
        assert context.strength == GraphContextStrength.LIMITED

    def test_neighbour_count_only_counts_nodes_touching_the_subject(self) -> None:
        graph = InfrastructureGraph(
            nodes=[_node("domain", is_subject=True), _node("ip", NodeType.IP), _node("asn", NodeType.ASN)],
            edges=[
                _edge("e1", "domain", "ip", EdgeType.RESOLVES_TO),
                _edge("e2", "ip", "asn", EdgeType.ANNOUNCED_BY),
            ],
        )

        context = GraphContextCalculator().calculate(graph, "domain")

        # "asn" is two hops from "domain", not a direct neighbour.
        assert context.neighbour_count == 1
        assert context.target_degree == 1

    def test_known_related_domains_excludes_the_subject_itself(self) -> None:
        graph = InfrastructureGraph(
            nodes=[
                _node("domain", is_subject=True),
                _node("sibling_0"),
                _node("sibling_1"),
            ],
            edges=[
                _edge("e1", "domain", "sibling_0", EdgeType.STRUCTURALLY_IDENTICAL_TO),
                _edge("e2", "domain", "sibling_1", EdgeType.STRUCTURALLY_IDENTICAL_TO),
            ],
        )

        context = GraphContextCalculator().calculate(graph, "domain")

        assert context.known_related_domains == 2

    def test_strength_increases_with_edge_count(self) -> None:
        subject = _node("domain", is_subject=True)
        calculator = GraphContextCalculator()

        sparse = InfrastructureGraph(nodes=[subject, _node("ip", NodeType.IP)], edges=[_edge("e1", "domain", "ip")])
        assert calculator.calculate(sparse, "domain").strength == GraphContextStrength.LIMITED

        richer_nodes = [subject] + [_node(f"n{i}", NodeType.IP) for i in range(6)]
        richer_edges = [_edge(f"e{i}", "domain", f"n{i}") for i in range(6)]
        rich = InfrastructureGraph(nodes=richer_nodes, edges=richer_edges)
        assert calculator.calculate(rich, "domain").strength == GraphContextStrength.RICH

    def test_neighbourhood_density_is_bounded_between_zero_and_one(self) -> None:
        graph = InfrastructureGraph(
            nodes=[_node("domain", is_subject=True), _node("ip", NodeType.IP)],
            edges=[_edge("e1", "domain", "ip")],
        )

        context = GraphContextCalculator().calculate(graph, "domain")

        assert 0.0 <= context.neighbourhood_density <= 1.0

    def test_graph_context_strength_is_a_bounded_numeric_value(self) -> None:
        """Part C.13 — sparse graph context: the numeric companion to `strength`.

        Not prediction confidence — see the field's docstring on `GraphContext`.
        """
        graph = InfrastructureGraph(nodes=[_node("domain", is_subject=True)], edges=[])

        context = GraphContextCalculator().calculate(graph, "domain")

        assert 0.0 <= context.graph_context_strength <= 1.0

    def test_graph_context_strength_is_zero_for_a_bare_graph(self) -> None:
        graph = InfrastructureGraph(nodes=[_node("domain", is_subject=True)], edges=[])

        context = GraphContextCalculator().calculate(graph, "domain")

        assert context.graph_context_strength == 0.0

    def test_graph_context_strength_increases_monotonically_with_edge_count(self) -> None:
        calculator = GraphContextCalculator()
        subject = _node("domain", is_subject=True)

        sparse = InfrastructureGraph(nodes=[subject, _node("ip", NodeType.IP)], edges=[_edge("e1", "domain", "ip")])
        richer_nodes = [subject] + [_node(f"n{i}", NodeType.IP) for i in range(6)]
        richer_edges = [_edge(f"e{i}", "domain", f"n{i}") for i in range(6)]
        rich = InfrastructureGraph(nodes=richer_nodes, edges=richer_edges)

        sparse_strength = calculator.calculate(sparse, "domain").graph_context_strength
        rich_strength = calculator.calculate(rich, "domain").graph_context_strength
        assert rich_strength > sparse_strength

    def test_graph_context_strength_saturates_at_one(self) -> None:
        subject = _node("domain", is_subject=True)
        nodes = [subject] + [_node(f"n{i}", NodeType.IP) for i in range(20)]
        edges = [_edge(f"e{i}", "domain", f"n{i}") for i in range(20)]
        graph = InfrastructureGraph(nodes=nodes, edges=edges)

        context = GraphContextCalculator().calculate(graph, "domain")

        assert context.graph_context_strength == 1.0

    def test_graph_context_has_no_field_literally_named_confidence(self) -> None:
        """A guard against the one thing the spec explicitly forbids: this
        numeric read of graph context must never be named/exposed as a
        confidence value — that's `FusionResult.confidence`'s job, a
        different concept entirely."""
        from domain.models.detection import GraphContext

        assert "graph_context_strength" in GraphContext.model_fields
        assert "confidence" not in GraphContext.model_fields
