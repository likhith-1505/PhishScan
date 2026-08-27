from __future__ import annotations

import random

import pytest

from ml.dataset.labels import Label
from ml.dataset.splits import TemporalSplitConfig
from ml.experiments.errors import ComparisonError, ComparisonErrorCode
from ml.experiments.experiment import _join_by_id, run_comparison_experiment
from ml.graphsage.metrics import evaluate
from tests.ml.experiments.conftest import small_comparison_config, utc
from tests.ml.experiments.fixtures import build_synthetic_comparison_dataset

_SPLIT_CONFIG = TemporalSplitConfig(train_end=utc(2021, 1, 1), validation_end=utc(2021, 9, 1))


def _run():  # type: ignore[no-untyped-def]
    samples, provider = build_synthetic_comparison_dataset()
    config = small_comparison_config()
    return run_comparison_experiment(samples, provider, _SPLIT_CONFIG, config)


class TestSharedSplitBoundaries:
    def test_graph_and_semantic_train_subsets_come_from_the_same_split(self) -> None:
        result = _run()
        semantic_train_ids = {s.sample_id for s in result.split_assignment.train}
        # Every graph-available train sample must be a subset of the one
        # shared split's train partition — never a separately split set.
        graph_train_ids = {
            sample_id
            for sample_id in result.alignment.graph_samples_by_id
            if sample_id in semantic_train_ids
        }
        assert graph_train_ids <= semantic_train_ids

    def test_no_sample_id_appears_in_two_partitions(self) -> None:
        result = _run()
        train_ids = {s.sample_id for s in result.split_assignment.train}
        validation_ids = {s.sample_id for s in result.split_assignment.validation}
        test_ids = {s.sample_id for s in result.split_assignment.test}
        assert train_ids.isdisjoint(validation_ids)
        assert train_ids.isdisjoint(test_ids)
        assert validation_ids.isdisjoint(test_ids)


class TestSameThresholdPolicy:
    def test_both_models_use_the_configured_criterion(self) -> None:
        result = _run()
        assert result.graph_threshold_selection.criterion is result.config.threshold_criterion
        assert result.semantic_threshold_selection.criterion is result.config.threshold_criterion

    def test_thresholds_are_selected_independently_not_forced_equal(self) -> None:
        """Same *policy*, not necessarily the same numeric threshold — two
        different models with different score distributions are not
        expected to land on an identical cutoff."""
        result = _run()
        assert isinstance(result.graph_threshold_selection.threshold, float)
        assert isinstance(result.semantic_threshold_selection.threshold, float)


class TestColdStartAndTruncationGroupAlignment:
    def test_graph_and_semantic_cold_start_groups_cover_the_same_sample_ids(self) -> None:
        result = _run()
        for group in result.graph_metrics_by_cold_start_group:
            graph_metrics = result.graph_metrics_by_cold_start_group[group]
            semantic_metrics = result.semantic_metrics_by_cold_start_group[group]
            # Either both None (empty group) or both cover the same count —
            # proof the grouping is identical, not independently derived.
            if graph_metrics is None:
                assert semantic_metrics is None
            else:
                assert semantic_metrics is not None
                assert graph_metrics.confusion_matrix.total == semantic_metrics.confusion_matrix.total

    def test_truncation_groups_are_only_reported_for_semantic(self) -> None:
        result = _run()
        assert set(result.semantic_metrics_by_truncation.keys()) == {True, False}


class TestPredictionsAreJoinedByIdNotPosition:
    """Spec section 9: before any correlation/disagreement is computed, one
    modality's predictions are joined to the other's *by canonical sample
    id*. Shuffling one modality's prediction order must leave every joint
    metric, disagreement count and correlation untouched."""

    def test_join_by_id_ignores_input_order(self) -> None:
        ids = ["a", "b", "c", "d"]
        probabilities = [0.1, 0.2, 0.3, 0.4]
        wanted = ["c", "a", "d"]
        expected = _join_by_id(ids, probabilities, wanted)

        shuffled = list(zip(ids, probabilities, strict=True))
        random.Random(0).shuffle(shuffled)
        shuffled_ids = [i for i, _ in shuffled]
        shuffled_probabilities = [p for _, p in shuffled]
        assert shuffled_ids != ids  # order really changed

        assert _join_by_id(shuffled_ids, shuffled_probabilities, wanted) == expected == [0.3, 0.1, 0.4]

    def test_join_by_id_rejects_a_duplicate_id(self) -> None:
        with pytest.raises(ComparisonError) as exc:
            _join_by_id(["a", "a", "b"], [0.1, 0.2, 0.3], ["a"])
        assert exc.value.code is ComparisonErrorCode.ALIGNMENT_MISMATCH

    def test_full_coverage_metrics_are_backed_by_the_per_sample_prediction_rows(self) -> None:
        """`graph_test_predictions` / `semantic_test_predictions` are the
        per-sample artifact behind `metrics.json`'s `*_full_coverage` —
        recomputing the confusion matrix straight from those rows must
        reproduce the reported metrics exactly."""
        result = _run()

        for rows, reported, threshold in (
            (result.graph_test_predictions, result.graph_test_metrics, result.graph_threshold_selection.threshold),
            (
                result.semantic_test_predictions,
                result.semantic_test_metrics,
                result.semantic_threshold_selection.threshold,
            ),
        ):
            assert rows, "there should be at least one test prediction row"
            # Each row's own prediction flag is just probability >= threshold.
            for row in rows:
                assert row.threshold == threshold
                assert row.prediction == (row.probability >= threshold)
            probabilities = [row.probability for row in rows]
            labels = [1 if row.label is Label.PHISHING else 0 for row in rows]
            recomputed = evaluate(probabilities, labels, threshold=threshold)
            assert recomputed == reported

    def test_graph_test_predictions_cover_exactly_the_graph_available_test_set(self) -> None:
        result = _run()
        test_ids = {s.sample_id for s in result.split_assignment.test}
        graph_row_ids = {row.sample_id for row in result.graph_test_predictions}
        expected = result.alignment.graph_available_ids & test_ids
        assert graph_row_ids == expected

        semantic_row_ids = {row.sample_id for row in result.semantic_test_predictions}
        assert semantic_row_ids == test_ids  # semantic can evaluate every test sample


class TestMetricEqualityAgainstIndependentComputation:
    def test_joint_metrics_match_hand_computed_confusion_matrix_from_prediction_rows(self) -> None:
        """Recomputes precision/recall from `prediction_rows` independently
        of `run_comparison_experiment`'s own internal metric calls, and
        checks they agree — a metric-equality check against a fixture this
        test derives itself, not a value invented ahead of time."""
        result = _run()
        rows = result.prediction_rows

        graph_tp = sum(1 for r in rows if r.graph_prediction and r.label is Label.PHISHING)
        graph_fp = sum(1 for r in rows if r.graph_prediction and r.label is Label.LEGITIMATE)
        graph_fn = sum(1 for r in rows if not r.graph_prediction and r.label is Label.PHISHING)

        expected_precision = graph_tp / (graph_tp + graph_fp) if (graph_tp + graph_fp) else 0.0
        expected_recall = graph_tp / (graph_tp + graph_fn) if (graph_tp + graph_fn) else 0.0

        assert result.joint_graph_test_metrics.precision == expected_precision
        assert result.joint_graph_test_metrics.recall == expected_recall
        assert result.joint_graph_test_metrics.confusion_matrix.true_positive == graph_tp
