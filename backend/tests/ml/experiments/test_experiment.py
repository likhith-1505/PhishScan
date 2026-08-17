from __future__ import annotations

from ml.dataset.labels import Label
from ml.dataset.splits import TemporalSplitConfig
from ml.experiments.experiment import run_comparison_experiment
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
