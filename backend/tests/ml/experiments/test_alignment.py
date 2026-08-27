from __future__ import annotations

import pytest

from ml.dataset.graph_provider import SyntheticGraphProvider
from ml.dataset.labels import Label
from ml.experiments.alignment import align_samples, reject_duplicate_sample_ids
from ml.experiments.errors import ComparisonError, ComparisonErrorCode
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


class TestDuplicateSampleIdRejection:
    """Sample identity is the seam graph and semantic are joined on
    (`alignment.py`'s docstring). Two `NormalizedSample`s sharing a
    `sample_id` — however they arise: a source emitting a non-unique record
    id, a buggy id derivation — silently collapse into one in every id-keyed
    structure downstream (`normalized_samples_by_id`, the per-id probability
    joins, the manifest). `align_samples` rejects them at the door; it never
    "repairs" the mismatch by keeping one.
    """

    _T = utc(2020, 1, 1)

    def _provider(self) -> SyntheticGraphProvider:
        return SyntheticGraphProvider(graphs={})

    def test_identical_id_different_target_is_rejected(self) -> None:
        # Adversarial case E: same sample_id, different target.
        samples = [
            make_normalized_sample(sample_id="dup", url="https://a.example", reference_time=self._T),
            make_normalized_sample(sample_id="dup", url="https://b.example", reference_time=self._T),
        ]
        with pytest.raises(ComparisonError) as exc:
            align_samples(samples, self._provider())
        assert exc.value.code is ComparisonErrorCode.DUPLICATE_SAMPLE_ID
        assert "dup" in str(exc.value)

    def test_identical_id_different_label_is_rejected(self) -> None:
        # Adversarial case H: same sample_id, different label.
        samples = [
            make_normalized_sample(sample_id="dup", url="https://a.example", reference_time=self._T, label=Label.PHISHING),
            make_normalized_sample(sample_id="dup", url="https://a.example", reference_time=self._T, label=Label.LEGITIMATE),
        ]
        with pytest.raises(ComparisonError) as exc:
            align_samples(samples, self._provider())
        assert exc.value.code is ComparisonErrorCode.DUPLICATE_SAMPLE_ID

    def test_identical_id_different_reference_time_is_rejected(self) -> None:
        # Adversarial case G: same sample_id, different reference_time.
        samples = [
            make_normalized_sample(sample_id="dup", url="https://a.example", reference_time=utc(2020, 1, 1)),
            make_normalized_sample(sample_id="dup", url="https://a.example", reference_time=utc(2021, 6, 1)),
        ]
        with pytest.raises(ComparisonError) as exc:
            align_samples(samples, self._provider())
        assert exc.value.code is ComparisonErrorCode.DUPLICATE_SAMPLE_ID

    def test_distinct_ids_same_target_are_fine_negative_control(self) -> None:
        # Adversarial case F: same target, different sample_id — legitimate
        # (a domain observed at two distinct times is two samples). Must NOT
        # raise.
        samples = [
            make_normalized_sample(sample_id="obs-1", url="https://a.example", reference_time=utc(2020, 1, 1)),
            make_normalized_sample(sample_id="obs-2", url="https://a.example", reference_time=utc(2021, 6, 1)),
        ]
        result = align_samples(samples, self._provider())
        assert set(result.normalized_samples_by_id) == {"obs-1", "obs-2"}

    def test_names_all_offending_ids(self) -> None:
        samples = [
            make_normalized_sample(sample_id="x", url="https://a.example", reference_time=self._T),
            make_normalized_sample(sample_id="x", url="https://b.example", reference_time=self._T),
            make_normalized_sample(sample_id="y", url="https://c.example", reference_time=self._T),
            make_normalized_sample(sample_id="y", url="https://d.example", reference_time=self._T),
        ]
        with pytest.raises(ComparisonError) as exc:
            reject_duplicate_sample_ids(samples)
        assert "x" in str(exc.value) and "y" in str(exc.value)

    def test_unique_ids_pass(self) -> None:
        reject_duplicate_sample_ids(
            [
                make_normalized_sample(sample_id="a", url="https://a.example", reference_time=self._T),
                make_normalized_sample(sample_id="b", url="https://b.example", reference_time=self._T),
            ]
        )
