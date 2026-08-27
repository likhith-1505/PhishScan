"""Tests for `compare_investigations` — deterministic infrastructure diffing.

Builds minimal synthetic `InvestigationResult`s directly (same pattern as
`test_report_builder.py`) rather than running the real pipeline, so added/
removed/unchanged node and edge sets can be controlled precisely instead of
depending on whatever the mock providers happen to return.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from domain.errors import TargetMismatchError
from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.models import InfrastructureEdge, InfrastructureGraph, InfrastructureNode
from domain.investigation.comparison import compare_investigations
from domain.investigation.diagnostics import InvestigationDiagnostics
from domain.investigation.enums import Classification, GraphContextStrength, RiskCategory
from domain.investigation.models import InvestigationResult
from tests.conftest import TEST_PROVENANCE


def _node(node_id: str, *, evidence_source: str | None = "dns") -> InfrastructureNode:
    return InfrastructureNode(provenance=TEST_PROVENANCE, 
        id=node_id,
        type=NodeType.IP,
        label=node_id,
        evidence_source=evidence_source,
    )


def _edge(
    edge_id: str, source: str, target: str, *, evidence_source: str | None = "dns"
) -> InfrastructureEdge:
    return InfrastructureEdge(provenance=TEST_PROVENANCE, 
        id=edge_id,
        source=source,
        target=target,
        type=EdgeType.RESOLVES_TO,
        evidence_source=evidence_source,
    )


def _result(
    *,
    result_id: str,
    domain: str,
    submitted_at: datetime,
    nodes: list[InfrastructureNode],
    edges: list[InfrastructureEdge],
) -> InvestigationResult:
    graph = InfrastructureGraph(nodes=nodes, edges=edges)
    return InvestigationResult(
        id=result_id,
        url=f"https://{domain}",
        domain=domain,
        status="completed",
        classification=Classification.LEGITIMATE,
        risk_category=RiskCategory.LOW,
        risk_score=5,
        model_confidence=80,
        evidence_coverage=100,
        semantic_score=0,
        graph_signal=10,
        graph_context_strength=GraphContextStrength.MODERATE,
        submitted_at=submitted_at,
        completed_at=submitted_at,
        summary="test",
        infrastructure={},
        infrastructure_graph=graph,
        related_domains_total=0,
        suspicious_neighbors_count=0,
        diagnostics=InvestigationDiagnostics(
            graph_construction_duration_ms=1.0,
            total_duration_ms=10.0,
            graph_node_count=len(graph.nodes),
            graph_edge_count=len(graph.edges),
        ),
    )


class TestSameTargetComparison:
    def test_added_and_removed_nodes_and_edges(self) -> None:
        earlier = _result(
            result_id="inv_a",
            domain="example.com",
            submitted_at=datetime(2026, 1, 1, tzinfo=UTC),
            nodes=[_node("ip:1.1.1.1"), _node("ip:2.2.2.2")],
            edges=[_edge("edge:1", "target", "ip:1.1.1.1")],
        )
        later = _result(
            result_id="inv_b",
            domain="example.com",
            submitted_at=datetime(2026, 2, 1, tzinfo=UTC),
            nodes=[_node("ip:1.1.1.1"), _node("ip:3.3.3.3")],
            edges=[
                _edge("edge:1", "target", "ip:1.1.1.1"),
                _edge("edge:2", "target", "ip:3.3.3.3"),
            ],
        )

        comparison = compare_investigations(earlier, later)

        assert [n.id for n in comparison.added_nodes] == ["ip:3.3.3.3"]
        assert [n.id for n in comparison.removed_nodes] == ["ip:2.2.2.2"]
        assert comparison.unchanged_node_count == 1
        assert [e.id for e in comparison.added_edges] == ["edge:2"]
        assert comparison.removed_edges == []
        assert comparison.unchanged_edge_count == 1

    def test_earlier_later_ordering_is_independent_of_argument_order(self) -> None:
        earlier = _result(
            result_id="inv_a",
            domain="example.com",
            submitted_at=datetime(2026, 1, 1, tzinfo=UTC),
            nodes=[_node("ip:1.1.1.1")],
            edges=[],
        )
        later = _result(
            result_id="inv_b",
            domain="example.com",
            submitted_at=datetime(2026, 2, 1, tzinfo=UTC),
            nodes=[_node("ip:1.1.1.1"), _node("ip:2.2.2.2")],
            edges=[],
        )

        forward = compare_investigations(earlier, later)
        reversed_args = compare_investigations(later, earlier)

        assert forward.earlier_investigation_id == "inv_a"
        assert forward.later_investigation_id == "inv_b"
        assert reversed_args.earlier_investigation_id == "inv_a"
        assert reversed_args.later_investigation_id == "inv_b"
        assert forward == reversed_args

    def test_equal_submitted_at_still_orders_deterministically_by_id(self) -> None:
        """Two investigations of the same target *can* share a `submitted_at`
        (a `FixedClock`, or two real submissions in one clock tick). Without a
        tie-breaker, `compare(a, b)` and `compare(b, a)` disagreed on which is
        `earlier` — the exact argument-order dependence the contract forbids.
        """
        ts = datetime(2026, 1, 1, tzinfo=UTC)
        a = _result(
            result_id="inv_a", domain="example.com", submitted_at=ts,
            nodes=[_node("ip:1.1.1.1")], edges=[],
        )
        b = _result(
            result_id="inv_b", domain="example.com", submitted_at=ts,
            nodes=[_node("ip:1.1.1.1"), _node("ip:2.2.2.2")], edges=[],
        )

        forward = compare_investigations(a, b)
        reversed_args = compare_investigations(b, a)

        assert forward == reversed_args
        assert forward.earlier_investigation_id == "inv_a"
        assert forward.later_investigation_id == "inv_b"
        assert [n.id for n in forward.added_nodes] == ["ip:2.2.2.2"]
        assert forward.removed_nodes == []

    def test_identical_graphs_produce_zero_changes(self) -> None:
        nodes = [_node("ip:1.1.1.1")]
        edges = [_edge("edge:1", "target", "ip:1.1.1.1")]
        a = _result(
            result_id="inv_a",
            domain="example.com",
            submitted_at=datetime(2026, 1, 1, tzinfo=UTC),
            nodes=nodes,
            edges=edges,
        )
        b = _result(
            result_id="inv_b",
            domain="example.com",
            submitted_at=datetime(2026, 2, 1, tzinfo=UTC),
            nodes=nodes,
            edges=edges,
        )

        comparison = compare_investigations(a, b)

        assert comparison.added_nodes == []
        assert comparison.removed_nodes == []
        assert comparison.added_edges == []
        assert comparison.removed_edges == []
        assert comparison.unchanged_node_count == 1
        assert comparison.unchanged_edge_count == 1

    def test_comparison_is_deterministic(self) -> None:
        earlier = _result(
            result_id="inv_a",
            domain="example.com",
            submitted_at=datetime(2026, 1, 1, tzinfo=UTC),
            nodes=[_node("ip:1.1.1.1")],
            edges=[],
        )
        later = _result(
            result_id="inv_b",
            domain="example.com",
            submitted_at=datetime(2026, 2, 1, tzinfo=UTC),
            nodes=[_node("ip:1.1.1.1"), _node("ip:2.2.2.2")],
            edges=[],
        )

        first = compare_investigations(earlier, later)
        second = compare_investigations(earlier, later)

        assert first == second


class TestDifferentTargetRejection:
    def test_different_domains_raise_target_mismatch_with_exact_message(self) -> None:
        a = _result(
            result_id="inv_a",
            domain="example.com",
            submitted_at=datetime(2026, 1, 1, tzinfo=UTC),
            nodes=[],
            edges=[],
        )
        b = _result(
            result_id="inv_b",
            domain="other-example.com",
            submitted_at=datetime(2026, 1, 1, tzinfo=UTC),
            nodes=[],
            edges=[],
        )

        with pytest.raises(TargetMismatchError) as exc_info:
            compare_investigations(a, b)

        assert (
            exc_info.value.message
            == "Investigation comparison is only available for the same target."
        )
        assert exc_info.value.code == "TARGET_MISMATCH"
