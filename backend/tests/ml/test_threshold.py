from __future__ import annotations

import pytest

from ml.graphsage.threshold import ThresholdCriterion, select_threshold


class TestMaxF1:
    def test_selects_a_threshold_that_maximizes_f1(self) -> None:
        probabilities = [0.1, 0.4, 0.6, 0.9]
        labels = [0, 0, 1, 1]

        selection = select_threshold(probabilities, labels, criterion=ThresholdCriterion.MAX_F1)

        assert selection.validation_metrics.f1 == 1.0
        assert selection.criterion is ThresholdCriterion.MAX_F1
        assert selection.target_recall_achieved is True

    def test_does_not_hardcode_point_five(self) -> None:
        """A dataset whose optimal separating threshold is nowhere near 0.5."""
        probabilities = [0.61, 0.62, 0.9, 0.95]
        labels = [0, 0, 1, 1]

        selection = select_threshold(probabilities, labels, criterion=ThresholdCriterion.MAX_F1)

        assert selection.threshold != 0.5
        assert selection.validation_metrics.f1 == 1.0


class TestTargetRecall:
    def test_achieves_the_target_recall_when_possible(self) -> None:
        probabilities = [0.1, 0.4, 0.6, 0.9]
        labels = [0, 0, 1, 1]

        selection = select_threshold(probabilities, labels, criterion=ThresholdCriterion.TARGET_RECALL, target_recall=1.0)

        assert selection.target_recall_achieved is True
        assert selection.validation_metrics.recall >= 1.0

    def test_falls_back_and_reports_when_unachievable(self) -> None:
        """A degenerate validation set with no positive examples at all —
        recall is undefined/zero at every threshold (predicting everyone
        positive, the best any threshold can do, still yields zero actual
        positives caught), so the target genuinely can't be met. Note that
        for any *non-degenerate* validation set, predicting everyone
        positive (the lowest candidate threshold) always achieves recall
        1.0 — this fallback path only fires in this kind of edge case."""
        probabilities = [0.9, 0.1]
        labels = [0, 0]

        selection = select_threshold(probabilities, labels, criterion=ThresholdCriterion.TARGET_RECALL, target_recall=1.0)

        assert selection.target_recall_achieved is False

    def test_prefers_the_highest_qualifying_threshold(self) -> None:
        """Among thresholds that all achieve the recall floor, the highest
        one maximizes precision — not an arbitrary one."""
        probabilities = [0.2, 0.5, 0.8]
        labels = [0, 1, 1]

        selection = select_threshold(probabilities, labels, criterion=ThresholdCriterion.TARGET_RECALL, target_recall=0.5)

        assert selection.threshold == 0.8


class TestEmptyInput:
    def test_raises_on_empty_validation_set(self) -> None:
        with pytest.raises(ValueError, match="empty"):
            select_threshold([], [])
