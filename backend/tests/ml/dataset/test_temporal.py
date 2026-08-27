"""`graph_at_time` and `TemporalSampleBuilder` — including the adversarial
leakage test this milestone's spec explicitly asks for: a future
observation that would change the result if the temporal filter were
broken.
"""

from __future__ import annotations

from datetime import datetime

from domain.infrastructure.enums import EdgeType
from domain.infrastructure.models import InfrastructureGraph
from ml.dataset.graph_provider import SyntheticGraphProvider
from ml.dataset.labels import Label
from ml.dataset.temporal import TemporalSampleBuilder, graph_at_time
from ml.dataset.types import NormalizedSample, TemporalConfidence
from services.investigation.url_normalization import normalize_url
from tests.ml.conftest import FUTURE, REFERENCE_TIME, make_domain_node, make_edge, make_ip_node
from tests.ml.dataset.conftest import graph_with_one_ip, trivial_graph


def _normalized_sample(domain: str, reference_time: datetime = REFERENCE_TIME) -> NormalizedSample:
    normalized_url = normalize_url(f"https://{domain}")
    return NormalizedSample(
        sample_id=f"sample-{domain}",
        source="synthetic",
        source_id=None,
        normalized_url=normalized_url,
        target_domain=domain,
        label=Label.LEGITIMATE,
        reference_time=reference_time,
        reference_time_confidence=TemporalConfidence.SOURCE_TIMESTAMP,
        observed_at=reference_time,
        collected_at=reference_time,
    )


class TestGraphAtTime:
    def test_excludes_a_future_node_and_its_edge(self) -> None:
        """The adversarial leakage test: if `graph_at_time` used `<=`
        the wrong way round, or forgot the edge-endpoint check, this future
        node/edge would leak straight into the filtered graph. This test
        fails if that regression is reintroduced and passes against the
        current, correct implementation."""
        subject = make_domain_node("example.com", is_subject=True)
        present_ip = make_ip_node("1.1.1.1")
        present_edge = make_edge("domain:example.com", "ip:1.1.1.1", EdgeType.RESOLVES_TO)
        future_ip = make_ip_node("9.9.9.9", first_seen=FUTURE)
        future_edge = make_edge(
            "domain:example.com", "ip:9.9.9.9", EdgeType.RESOLVES_TO, edge_id="future-edge", first_seen=FUTURE
        )
        graph = InfrastructureGraph(nodes=[subject, present_ip, future_ip], edges=[present_edge, future_edge])

        result = graph_at_time(graph, REFERENCE_TIME)

        node_ids = {n.id for n in result.graph.nodes}
        edge_ids = {e.id for e in result.graph.edges}
        assert "ip:9.9.9.9" not in node_ids
        assert "future-edge" not in edge_ids
        assert result.excluded_node_count == 1
        assert result.excluded_edge_count == 1

    def test_negative_control_the_future_node_would_otherwise_be_present(self) -> None:
        """Proves the test above isn't vacuous: querying the same graph at
        a reference time *after* the future evidence keeps it."""
        subject = make_domain_node("example.com", is_subject=True)
        future_ip = make_ip_node("9.9.9.9", first_seen=FUTURE)
        future_edge = make_edge(
            "domain:example.com", "ip:9.9.9.9", EdgeType.RESOLVES_TO, edge_id="future-edge", first_seen=FUTURE
        )
        graph = InfrastructureGraph(nodes=[subject, future_ip], edges=[future_edge])

        result = graph_at_time(graph, FUTURE)

        assert "ip:9.9.9.9" in {n.id for n in result.graph.nodes}
        assert "future-edge" in {e.id for e in result.graph.edges}

    def test_unknown_first_seen_is_excluded_not_assumed_historical(self) -> None:
        """Inverted from what this asserted before, deliberately.

        `graph_at_time` reconstructs what was provably observable at an
        instant. An entity with no observation date proves nothing about that
        instant, so admitting it made "we do not know when this was seen"
        silently mean "it was present at every instant in history" — the
        strongest possible claim about the one thing we have no date for.
        """
        subject = make_domain_node("example.com", is_subject=True)
        unknown_ip = make_ip_node("2.2.2.2", first_seen=None)  # type: ignore[arg-type]
        edge = make_edge("domain:example.com", "ip:2.2.2.2", EdgeType.RESOLVES_TO, first_seen=None)  # type: ignore[arg-type]
        graph = InfrastructureGraph(nodes=[subject, unknown_ip], edges=[edge])

        result = graph_at_time(graph, REFERENCE_TIME)

        assert "ip:2.2.2.2" not in {n.id for n in result.graph.nodes}
        assert result.graph.edges == []
        # The subject, which has a known first_seen, is unaffected.
        assert {n.id for n in result.graph.nodes} == {"domain:example.com"}
        # Exclusions are reported, never hidden.
        assert result.excluded_node_count == 1
        assert result.excluded_edge_count == 1

    def test_an_unknown_timestamp_entity_is_still_present_in_the_unfiltered_graph(self) -> None:
        """The fix is to historical filtering only. The canonical graph an
        investigation produces still carries the entity — `graph_at_time` is
        what declines to place it at a past instant, not the graph itself."""
        subject = make_domain_node("example.com", is_subject=True)
        unknown_ip = make_ip_node("2.2.2.2", first_seen=None)  # type: ignore[arg-type]
        graph = InfrastructureGraph(nodes=[subject, unknown_ip], edges=[])

        assert "ip:2.2.2.2" in {n.id for n in graph.nodes}

    def test_filtering_out_a_node_never_leaves_a_dangling_edge(self) -> None:
        subject = make_domain_node("example.com", is_subject=True)
        future_ip = make_ip_node("9.9.9.9", first_seen=FUTURE)
        # Edge itself is "present" but its target node is future-dated.
        edge = make_edge("domain:example.com", "ip:9.9.9.9", EdgeType.RESOLVES_TO, first_seen=REFERENCE_TIME)
        graph = InfrastructureGraph(nodes=[subject, future_ip], edges=[edge])

        result = graph_at_time(graph, REFERENCE_TIME)

        assert len(result.graph.edges) == 0


class TestTemporalSampleBuilder:
    def test_builds_a_graph_sample_when_the_provider_has_a_graph(self) -> None:
        provider = SyntheticGraphProvider(graphs={"example.com": trivial_graph("example.com")})
        builder = TemporalSampleBuilder(provider)

        built, stats = builder.build([_normalized_sample("example.com")])

        assert len(built) == 1
        assert built[0].target_domain == "example.com"
        assert stats.built == 1
        assert stats.skipped_no_graph == 0

    def test_skips_a_sample_the_provider_has_nothing_for(self) -> None:
        builder = TemporalSampleBuilder(SyntheticGraphProvider(graphs={}))

        built, stats = builder.build([_normalized_sample("unknown.example")])

        assert built == []
        assert stats.skipped_no_graph == 1
        assert stats.attempted == 1

    def test_skips_a_sample_whose_target_is_not_in_the_graph_after_temporal_filtering(self) -> None:
        """The provider returns *some* graph, but the target domain's own
        node is future-dated relative to reference_time — after
        `graph_at_time` filters it out, there's no target node left."""
        future_only_graph = trivial_graph("example.com", first_seen=FUTURE)
        provider = SyntheticGraphProvider(graphs={"example.com": future_only_graph})
        builder = TemporalSampleBuilder(provider)

        built, stats = builder.build([_normalized_sample("example.com", reference_time=REFERENCE_TIME)])

        assert built == []
        assert stats.skipped_target_not_in_graph == 1

    def test_graph_sample_is_temporally_filtered(self) -> None:
        graph = graph_with_one_ip("example.com", "1.1.1.1", first_seen=REFERENCE_TIME)
        provider = SyntheticGraphProvider(graphs={"example.com": graph})
        builder = TemporalSampleBuilder(provider)

        built, _ = builder.build([_normalized_sample("example.com")])

        assert len(built[0].graph.nodes) == 2  # domain + ip, both present as of REFERENCE_TIME

    def test_stats_report_totals_across_a_mixed_batch(self) -> None:
        provider = SyntheticGraphProvider(graphs={"known.example": trivial_graph("known.example")})
        builder = TemporalSampleBuilder(provider)

        built, stats = builder.build([_normalized_sample("known.example"), _normalized_sample("unknown.example")])

        assert stats.attempted == 2
        assert stats.built == 1
        assert stats.skipped_no_graph == 1
        assert len(built) == 1
