from __future__ import annotations

from ml.dataset.graph_provider import SyntheticGraphProvider
from ml.experiments.alignment import align_samples
from tests.ml.experiments.conftest import graph_with_n_ips, make_normalized_sample, utc


class TestAlignSamples:
    def test_every_normalized_sample_is_present_regardless_of_graph_availability(self) -> None:
        samples = [
            make_normalized_sample(sample_id="a", url="https://has-graph.example", reference_time=utc(2020, 1, 1)),
            make_normalized_sample(sample_id="b", url="https://no-graph.example", reference_time=utc(2020, 1, 1)),
        ]
        provider = SyntheticGraphProvider(graphs={"has-graph.example": graph_with_n_ips("has-graph.example", 1, first_seen=utc(2020, 1, 1))})

        result = align_samples(samples, provider)

        assert set(result.normalized_samples_by_id) == {"a", "b"}
        assert "a" in result.graph_available_ids
        assert "b" not in result.graph_available_ids
        assert "b" in result.semantic_available_ids  # never silently dropped

    def test_coverage_counts_reflect_missing_graphs(self) -> None:
        samples = [make_normalized_sample(sample_id=f"s{i}", url=f"https://d{i}.example", reference_time=utc(2020, 1, 1)) for i in range(5)]
        # Only two of five have a graph.
        provider = SyntheticGraphProvider(
            graphs={
                "d0.example": graph_with_n_ips("d0.example", 1, first_seen=utc(2020, 1, 1)),
                "d1.example": graph_with_n_ips("d1.example", 2, first_seen=utc(2020, 1, 1)),
            }
        )

        result = align_samples(samples, provider)

        assert len(result.graph_available_ids) == 2
        assert len(result.semantic_available_ids) == 5
        assert len(result.joint_available_ids) == 2
        assert result.build_stats.skipped_no_graph == 3

    def test_semantic_invalid_ids_is_empty_by_default(self) -> None:
        samples = [make_normalized_sample(sample_id="a", url="https://a.example", reference_time=utc(2020, 1, 1))]
        result = align_samples(samples, SyntheticGraphProvider(graphs={}))
        assert result.semantic_invalid_ids == frozenset()


class TestMismatchedSampleFixtureCatchesAlignmentBugs:
    """The deliberately adversarial fixture this milestone's spec asks for:
    a `GraphProvider` bug that returns the *wrong* domain's graph for a
    requested target. The comparison layer must not silently accept it —
    the target-domain-identity check inside `TemporalSampleBuilder`
    (reused, not reimplemented, by `align_samples`) must catch it."""

    def test_a_graph_for_the_wrong_domain_is_rejected_not_silently_accepted(self) -> None:
        # Deliberately buggy provider: asked for "a.example", but the graph
        # it hands back has a *different* domain as its subject node.
        wrong_domain_graph = graph_with_n_ips("b.example", 1, first_seen=utc(2020, 1, 1))
        provider = SyntheticGraphProvider(graphs={"a.example": wrong_domain_graph})

        sample = make_normalized_sample(sample_id="a", url="https://a.example", reference_time=utc(2020, 1, 1))
        result = align_samples([sample], provider)

        # The mismatch must be caught: "a" is NOT treated as graph-available,
        # because no node in the returned graph identifies as a.example's
        # own subject node.
        assert "a" not in result.graph_available_ids
        assert result.build_stats.skipped_target_not_in_graph == 1

    def test_correctly_matched_domain_is_accepted_negative_control(self) -> None:
        """Proves the test above isn't vacuous — the identical setup with a
        correctly-matching domain succeeds."""
        correct_graph = graph_with_n_ips("a.example", 1, first_seen=utc(2020, 1, 1))
        provider = SyntheticGraphProvider(graphs={"a.example": correct_graph})

        sample = make_normalized_sample(sample_id="a", url="https://a.example", reference_time=utc(2020, 1, 1))
        result = align_samples([sample], provider)

        assert "a" in result.graph_available_ids
