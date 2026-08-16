from __future__ import annotations

from ml.graphsage.metrics import (
    confusion_matrix_at_threshold,
    evaluate,
    pr_auc,
    precision_recall_f1,
    roc_auc,
)


class TestConfusionMatrix:
    def test_perfect_predictions(self) -> None:
        cm = confusion_matrix_at_threshold([0.9, 0.1], [1, 0], threshold=0.5)
        assert cm.true_positive == 1
        assert cm.true_negative == 1
        assert cm.false_positive == 0
        assert cm.false_negative == 0

    def test_all_wrong(self) -> None:
        cm = confusion_matrix_at_threshold([0.1, 0.9], [1, 0], threshold=0.5)
        assert cm.false_negative == 1
        assert cm.false_positive == 1

    def test_threshold_is_inclusive(self) -> None:
        cm = confusion_matrix_at_threshold([0.5], [1], threshold=0.5)
        assert cm.true_positive == 1


class TestPrecisionRecallF1:
    def test_perfect_classifier(self) -> None:
        cm = confusion_matrix_at_threshold([0.9, 0.1, 0.8, 0.2], [1, 0, 1, 0], threshold=0.5)
        precision, recall, f1 = precision_recall_f1(cm)
        assert precision == 1.0
        assert recall == 1.0
        assert f1 == 1.0

    def test_no_predicted_positives_gives_zero_precision_not_a_crash(self) -> None:
        cm = confusion_matrix_at_threshold([0.1, 0.2], [1, 0], threshold=0.99)
        precision, recall, f1 = precision_recall_f1(cm)
        assert precision == 0.0
        assert recall == 0.0
        assert f1 == 0.0

    def test_no_actual_positives_gives_zero_recall_not_a_crash(self) -> None:
        cm = confusion_matrix_at_threshold([0.9], [0], threshold=0.5)
        precision, recall, f1 = precision_recall_f1(cm)
        assert recall == 0.0


class TestRocAuc:
    def test_perfect_separation_gives_one(self) -> None:
        assert roc_auc([0.9, 0.8, 0.2, 0.1], [1, 1, 0, 0]) == 1.0

    def test_inverted_scores_give_zero(self) -> None:
        assert roc_auc([0.1, 0.2, 0.8, 0.9], [1, 1, 0, 0]) == 0.0

    def test_random_scores_give_roughly_half(self) -> None:
        auc = roc_auc([0.5, 0.5, 0.5, 0.5], [1, 0, 1, 0])
        assert auc == 0.5

    def test_undefined_when_only_one_class_present(self) -> None:
        assert roc_auc([0.1, 0.9], [1, 1]) is None
        assert roc_auc([0.1, 0.9], [0, 0]) is None

    def test_ties_use_average_rank(self) -> None:
        # Two positives and two negatives share the same score — should not crash,
        # and should land between the perfect and inverted extremes.
        auc = roc_auc([0.5, 0.5, 0.5, 0.5], [1, 1, 0, 0])
        assert auc == 0.5


class TestPrAuc:
    def test_perfect_separation_gives_one(self) -> None:
        assert pr_auc([0.9, 0.8, 0.2, 0.1], [1, 1, 0, 0]) == 1.0

    def test_undefined_when_only_one_class_present(self) -> None:
        assert pr_auc([0.1, 0.9], [1, 1]) is None
        assert pr_auc([0.1, 0.9], [0, 0]) is None

    def test_bounded_between_zero_and_one(self) -> None:
        auc = pr_auc([0.3, 0.7, 0.4, 0.6], [0, 1, 1, 0])
        assert auc is not None
        assert 0.0 <= auc <= 1.0


class TestEvaluate:
    def test_returns_a_full_metrics_bundle(self) -> None:
        metrics = evaluate([0.9, 0.1, 0.8, 0.2], [1, 0, 1, 0], threshold=0.5)
        assert metrics.precision == 1.0
        assert metrics.recall == 1.0
        assert metrics.f1 == 1.0
        assert metrics.accuracy == 1.0
        assert metrics.roc_auc == 1.0
        assert metrics.pr_auc == 1.0
        assert metrics.threshold == 0.5
        assert metrics.confusion_matrix.total == 4

    def test_accuracy_is_not_fooled_by_majority_class_alone(self) -> None:
        """A model that predicts everything negative on an imbalanced set
        gets high accuracy but zero recall — this is exactly why recall/F1,
        not accuracy, are this project's primary metrics."""
        probabilities = [0.1] * 9 + [0.1]
        labels = [0] * 9 + [1]
        metrics = evaluate(probabilities, labels, threshold=0.5)
        assert metrics.accuracy == 0.9
        assert metrics.recall == 0.0
