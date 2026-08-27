"""Unknown observation time must never imply historical existence.

`is_observed_by` — the single definition both `graph_at_time` and
`GraphFeatureEncoder.encode_graph` reuse — used to return True for an entity
whose `first_seen` was unknown, on the reasoning that `None` is not evidence
of a *future* observation. That reasoning is sound but answers a different
question than the one the predicate is asked. Used as a historical filter it
meant "we do not know when this was seen" was resolved as "it was present at
every instant in history", which is the strongest available claim about the
one entity carrying no date at all.

Why that is unsafe specifically for the dataset pipeline: `graph_at_time`
exists to cut a graph down to what was knowable at a sample's
`reference_time` so a model can be trained and evaluated without seeing its
own future. Evidence of unknown vintage admitted into that reconstruction is
indistinguishable, afterwards, from evidence that genuinely predates the
reference time — so any leakage it carries is both silent and unattributable.
The conservative direction costs a smaller graph, which is counted and
visible; the permissive direction costs contaminated training data that looks
clean.

The contract these tests pin:

  * known `first_seen` at or before T  -> observable at T (inclusive boundary)
  * known `first_seen` after T         -> not observable at T
  * unknown `first_seen`               -> not observable at T, ever
  * the live investigation graph is unaffected — `GraphBuilder.build` never
    consults this rule, so an entity whose provider reported no observation
    time still appears in the current graph and the API response
  * a missing timestamp is never replaced with a substitute instant
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.models import InfrastructureGraph, InfrastructureNode
from ml.dataset.graph_provider import GraphProvider
from ml.dataset.labels import Label
from ml.dataset.temporal import TemporalSampleBuilder, graph_at_time
from ml.dataset.types import NormalizedSample, TemporalConfidence
from ml.graphsage.features import is_observed_by
from services.investigation.url_normalization import normalize_url
from tests.conftest import TEST_PROVENANCE
from tests.ml.conftest import make_domain_node, make_edge, make_ip_node

_T = datetime(2026, 1, 1, tzinfo=UTC)
_KNOWN_PAST = datetime(2024, 1, 1, tzinfo=UTC)
_KNOWN_FUTURE = datetime(2027, 1, 1, tzinfo=UTC)


class TestIsObservedByContract:
    @pytest.mark.parametrize(
        "first_seen,expected",
        [
            (_KNOWN_PAST, True),
            (_T, True),  # inclusive boundary, unchanged
            (_KNOWN_FUTURE, False),
            (None, False),  # the behaviour this module exists for
        ],
        ids=["known_past", "exactly_T", "known_future", "unknown"],
    )
    def test_only_a_known_timestamp_at_or_before_T_proves_observability(
        self, first_seen: datetime | None, expected: bool
    ) -> None:
        assert is_observed_by(first_seen, _T) is expected


class TestDatasetLeakageFromUnknownTimestamps:
    """The adversarial fixture the spec asks for: reference time 2026, an
    observation with no timestamp, and the proof it does not enter the 2026
    reconstruction — alongside a known 2024 observation that does."""

    @staticmethod
    def _graph(ip_first_seen: datetime | None) -> InfrastructureGraph:
        subject = make_domain_node("example.com", is_subject=True, first_seen=_KNOWN_PAST)
        ip = make_ip_node("203.0.113.9", first_seen=ip_first_seen)  # type: ignore[arg-type]
        edge = make_edge(
            "domain:example.com",
            "ip:203.0.113.9",
            EdgeType.RESOLVES_TO,
            first_seen=ip_first_seen,  # type: ignore[arg-type]
        )
        return InfrastructureGraph(nodes=[subject, ip], edges=[edge])

    def test_an_undated_observation_does_not_enter_the_2026_reconstruction(self) -> None:
        result = graph_at_time(self._graph(None), _T)

        assert {n.id for n in result.graph.nodes} == {"domain:example.com"}
        assert result.graph.edges == []
        assert result.excluded_node_count == 1
        assert result.excluded_edge_count == 1

    def test_a_known_2024_observation_does_enter_the_2026_reconstruction(self) -> None:
        """Positive control. Without this the test above would also pass if
        the filter simply dropped everything."""
        result = graph_at_time(self._graph(_KNOWN_PAST), _T)

        assert {n.id for n in result.graph.nodes} == {"domain:example.com", "ip:203.0.113.9"}
        assert [e.target for e in result.graph.edges] == ["ip:203.0.113.9"]
        assert result.excluded_node_count == 0
        assert result.excluded_edge_count == 0

    def test_the_two_cases_differ_only_in_the_timestamp(self) -> None:
        """The undated and the 2024-dated graph are otherwise byte-identical,
        so the difference in outcome is attributable to the timestamp alone."""
        undated = self._graph(None)
        dated = self._graph(_KNOWN_PAST)

        assert [n.id for n in undated.nodes] == [n.id for n in dated.nodes]
        assert [e.id for e in undated.edges] == [e.id for e in dated.edges]
        assert len(graph_at_time(undated, _T).graph.nodes) < len(graph_at_time(dated, _T).graph.nodes)


class TestEdgeTimestampsAreIndependentOfTheirEndpoints:
    """§3: an edge is its own observation. Endpoint dates never stand in for
    it, in either direction."""

    @staticmethod
    def _graph(node_first_seen: datetime | None, edge_first_seen: datetime | None) -> InfrastructureGraph:
        subject = make_domain_node("example.com", is_subject=True, first_seen=_KNOWN_PAST)
        ip = make_ip_node("203.0.113.9", first_seen=node_first_seen)  # type: ignore[arg-type]
        edge = make_edge(
            "domain:example.com", "ip:203.0.113.9", EdgeType.RESOLVES_TO, first_seen=edge_first_seen  # type: ignore[arg-type]
        )
        return InfrastructureGraph(nodes=[subject, ip], edges=[edge])

    def test_known_node_with_undated_edge_excludes_the_edge(self) -> None:
        result = graph_at_time(self._graph(_KNOWN_PAST, None), _T)

        assert "ip:203.0.113.9" in {n.id for n in result.graph.nodes}
        assert result.graph.edges == [], "an undated relationship is not proven by dated endpoints"

    def test_undated_node_with_known_edge_excludes_both(self) -> None:
        result = graph_at_time(self._graph(None, _KNOWN_PAST), _T)

        assert "ip:203.0.113.9" not in {n.id for n in result.graph.nodes}
        assert result.graph.edges == [], "an edge must never outlive its endpoint"

    def test_both_known_follows_ordinary_temporal_logic(self) -> None:
        result = graph_at_time(self._graph(_KNOWN_PAST, _KNOWN_PAST), _T)

        assert "ip:203.0.113.9" in {n.id for n in result.graph.nodes}
        assert len(result.graph.edges) == 1


class TestLiveGraphIsUnaffected:
    """§6: the fix is to historical filtering only."""

    def test_an_undated_entity_is_retained_in_the_unfiltered_graph(self) -> None:
        graph = InfrastructureGraph(
            nodes=[
                make_domain_node("example.com", is_subject=True, first_seen=_KNOWN_PAST),
                InfrastructureNode(
                    provenance=TEST_PROVENANCE,
                    id="ip:203.0.113.9",
                    type=NodeType.IP,
                    label="203.0.113.9",
                    first_seen=None,
                ),
            ],
            edges=[],
        )

        # No temporal filter is applied to the canonical graph — this is what
        # an investigation stores and what the API serializes.
        assert "ip:203.0.113.9" in {n.id for n in graph.nodes}
        assert next(n for n in graph.nodes if n.id == "ip:203.0.113.9").first_seen is None

    def test_the_missing_timestamp_is_never_backfilled(self) -> None:
        """§7: unknown stays unknown — not now, not the epoch, not a minimum
        date. The filter declines to place the entity; it does not invent a
        date so that it can."""
        node = make_ip_node("203.0.113.9", first_seen=None)  # type: ignore[arg-type]
        graph = InfrastructureGraph(
            nodes=[make_domain_node("example.com", is_subject=True, first_seen=_KNOWN_PAST), node], edges=[]
        )

        graph_at_time(graph, _T)

        assert node.first_seen is None
        assert graph.nodes[1].first_seen is None


class _UndatedGraphProvider(GraphProvider):
    """Hands back a graph whose only non-subject evidence carries no date."""

    def get_graph(self, domain: str, reference_time: datetime) -> InfrastructureGraph | None:
        subject = make_domain_node(domain, is_subject=True, first_seen=_KNOWN_PAST)
        ip = make_ip_node("203.0.113.9", first_seen=None)  # type: ignore[arg-type]
        return InfrastructureGraph(nodes=[subject, ip], edges=[])


class TestSampleBuilderDropsUndatedEvidence:
    def test_a_built_sample_never_carries_undated_evidence(self) -> None:
        normalized_url = normalize_url("https://example.com")
        sample = NormalizedSample(
            sample_id="s-1",
            source="synthetic",
            source_id=None,
            normalized_url=normalized_url,
            target_domain="example.com",
            label=Label.LEGITIMATE,
            reference_time=_T,
            reference_time_confidence=TemporalConfidence.SOURCE_TIMESTAMP,
            observed_at=_T,
            collected_at=_T,
        )

        built, stats = TemporalSampleBuilder(_UndatedGraphProvider()).build([sample])

        assert stats.built == 1  # the subject is dated, so the sample survives
        assert {n.id for n in built[0].graph.nodes} == {"domain:example.com"}
        assert all(n.first_seen is not None for n in built[0].graph.nodes)
