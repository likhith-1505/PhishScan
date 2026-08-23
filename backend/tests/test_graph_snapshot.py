from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from domain.infrastructure.snapshot import build_graph_snapshot
from services.enrichment.asn_coverage import AsnCoverage
from services.enrichment.models import EnrichmentResult
from services.graph.builder import GraphBuilder, subject_node_id
from services.graph.context import GraphContextCalculator
from utils.clock import FixedClock

_NOW = datetime(2026, 1, 1, tzinfo=UTC)


def _empty_enrichment(hostname: str) -> EnrichmentResult:
    return EnrichmentResult(hostname=hostname, dns=None, rdap=None, certificate_transparency=None, asn_coverage=AsnCoverage())


class TestGraphSnapshot:
    """Part C.14/15 — graph snapshot generation and target node selection."""

    def test_snapshot_carries_investigation_id_and_timestamps(self) -> None:
        graph = GraphBuilder(clock=FixedClock(_NOW)).build("example.com", _empty_enrichment("example.com"))
        context = GraphContextCalculator().calculate(graph, subject_node_id("example.com"))

        snapshot = build_graph_snapshot(
            investigation_id="inv_abc123",
            target_node_id=subject_node_id("example.com"),
            graph=graph,
            context=context,
            created_at=_NOW,
        )

        assert snapshot.investigation_id == "inv_abc123"
        assert snapshot.created_at == _NOW

    def test_target_node_is_identifiable_and_present_in_the_graph(self) -> None:
        graph = GraphBuilder(clock=FixedClock(_NOW)).build("example.com", _empty_enrichment("example.com"))
        context = GraphContextCalculator().calculate(graph, subject_node_id("example.com"))

        snapshot = build_graph_snapshot(
            investigation_id="inv_abc123",
            target_node_id=subject_node_id("example.com"),
            graph=graph,
            context=context,
            created_at=_NOW,
        )

        target_nodes = [n for n in snapshot.graph.nodes if n.id == snapshot.target_node_id]
        assert len(target_nodes) == 1
        assert target_nodes[0].is_subject is True

    def test_snapshot_graph_and_context_are_the_ones_passed_in(self) -> None:
        graph = GraphBuilder(clock=FixedClock(_NOW)).build("example.com", _empty_enrichment("example.com"))
        context = GraphContextCalculator().calculate(graph, subject_node_id("example.com"))

        snapshot = build_graph_snapshot(
            investigation_id="inv_abc123",
            target_node_id=subject_node_id("example.com"),
            graph=graph,
            context=context,
            created_at=_NOW,
        )

        assert snapshot.graph == graph
        assert snapshot.context == context

    def test_snapshot_is_immutable(self) -> None:
        graph = GraphBuilder(clock=FixedClock(_NOW)).build("example.com", _empty_enrichment("example.com"))
        context = GraphContextCalculator().calculate(graph, subject_node_id("example.com"))
        snapshot = build_graph_snapshot(
            investigation_id="inv_abc123",
            target_node_id=subject_node_id("example.com"),
            graph=graph,
            context=context,
            created_at=_NOW,
        )

        with pytest.raises(ValidationError):
            snapshot.investigation_id = "inv_other"  # type: ignore[misc]

    def test_two_different_hostnames_produce_different_target_node_ids(self) -> None:
        graph_a = GraphBuilder(clock=FixedClock(_NOW)).build("a.example", _empty_enrichment("a.example"))
        graph_b = GraphBuilder(clock=FixedClock(_NOW)).build("b.example", _empty_enrichment("b.example"))

        snapshot_a = build_graph_snapshot(
            investigation_id="inv_a",
            target_node_id=subject_node_id("a.example"),
            graph=graph_a,
            context=GraphContextCalculator().calculate(graph_a, subject_node_id("a.example")),
            created_at=_NOW,
        )
        snapshot_b = build_graph_snapshot(
            investigation_id="inv_b",
            target_node_id=subject_node_id("b.example"),
            graph=graph_b,
            context=GraphContextCalculator().calculate(graph_b, subject_node_id("b.example")),
            created_at=_NOW,
        )

        assert snapshot_a.target_node_id != snapshot_b.target_node_id
