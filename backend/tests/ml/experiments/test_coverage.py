from __future__ import annotations

from ml.dataset.graph_provider import SyntheticGraphProvider
from ml.experiments.alignment import align_samples
from ml.experiments.coverage import compute_coverage
from tests.ml.experiments.conftest import graph_with_n_ips, make_normalized_sample, utc


def _alignment(graph_domains: set[str], all_domains: list[str]):  # type: ignore[no-untyped-def]
    samples = [make_normalized_sample(sample_id=d, url=f"https://{d}", reference_time=utc(2020, 1, 1)) for d in all_domains]
    graphs = {d: graph_with_n_ips(d, 1, first_seen=utc(2020, 1, 1)) for d in graph_domains}
    return align_samples(samples, SyntheticGraphProvider(graphs=graphs))


class TestComputeCoverage:
    def test_full_coverage(self) -> None:
        domains = ["a.example", "b.example"]
        alignment = _alignment(set(domains), domains)
        report = compute_coverage(alignment, domains)
        assert report.total_count == 2
        assert report.graph_available_count == 2
        assert report.semantic_available_count == 2
        assert report.joint_available_count == 2
        assert report.graph_missing_count == 0

    def test_partial_graph_coverage(self) -> None:
        domains = ["a.example", "b.example", "c.example"]
        alignment = _alignment({"a.example"}, domains)
        report = compute_coverage(alignment, domains)
        assert report.graph_available_count == 1
        assert report.semantic_available_count == 3
        assert report.joint_available_count == 1
        assert report.graph_missing_count == 2
        assert report.semantic_only_count == 2
        assert report.graph_only_count == 0

    def test_restricted_to_a_specific_sample_id_subset(self) -> None:
        domains = ["a.example", "b.example", "c.example"]
        alignment = _alignment(set(domains), domains)
        report = compute_coverage(alignment, ["a.example"])
        assert report.total_count == 1
        assert report.joint_available_count == 1

    def test_empty_sample_set(self) -> None:
        alignment = _alignment(set(), [])
        report = compute_coverage(alignment, [])
        assert report.total_count == 0
        assert report.graph_available_count == 0


class TestCoverageAccountingInvariant:
    """`joint + graph_only + semantic_only + neither == total`, exactly, for
    every possible split of graph availability — the spec's section 8
    invariant. `compute_coverage` enforces it internally; these tests pin
    that it holds across the range of coverage shapes."""

    def test_invariant_holds_with_partial_graph_coverage(self) -> None:
        domains = [f"d{i}.example" for i in range(7)]
        alignment = _alignment({"d0.example", "d3.example", "d6.example"}, domains)
        report = compute_coverage(alignment, domains)
        assert (
            report.joint_available_count
            + report.graph_only_count
            + report.semantic_only_count
            + report.neither_available_count
            == report.total_count
        )
        # Semantic is always available today, so every non-joint sample is
        # semantic-only and nothing is "neither".
        assert report.neither_available_count == 0
        assert report.graph_only_count == 0
        assert report.semantic_only_count == 4

    def test_invariant_holds_with_no_graph_coverage(self) -> None:
        domains = ["a.example", "b.example"]
        alignment = _alignment(set(), domains)
        report = compute_coverage(alignment, domains)
        assert report.joint_available_count == 0
        assert report.semantic_only_count == 2
        assert (
            report.joint_available_count
            + report.graph_only_count
            + report.semantic_only_count
            + report.neither_available_count
            == report.total_count
        )

    def test_counts_are_never_negative(self) -> None:
        domains = ["a.example", "b.example", "c.example"]
        alignment = _alignment({"a.example"}, domains)
        report = compute_coverage(alignment, domains)
        for value in (
            report.joint_available_count,
            report.graph_only_count,
            report.semantic_only_count,
            report.neither_available_count,
            report.graph_missing_count,
            report.semantic_invalid_count,
        ):
            assert value >= 0

    def test_a_sample_id_not_in_either_modality_counts_as_neither(self) -> None:
        # `compute_coverage` is asked about an id that is in neither the
        # graph nor the semantic available set (not in the alignment at all).
        domains = ["a.example"]
        alignment = _alignment({"a.example"}, domains)
        report = compute_coverage(alignment, ["a.example", "ghost"])
        assert report.total_count == 2
        assert report.joint_available_count == 1
        assert report.neither_available_count == 1
        assert (
            report.joint_available_count
            + report.graph_only_count
            + report.semantic_only_count
            + report.neither_available_count
            == report.total_count
        )
