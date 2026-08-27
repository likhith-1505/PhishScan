from __future__ import annotations

from ml.dataset.cold_start import ColdStartGroup
from ml.dataset.labels import Label
from ml.experiments.disagreement import categorize_samples, compute_disagreement
from ml.experiments.predictions import PredictionRow


def _row(sample_id: str, label: Label, graph_pred: bool, semantic_pred: bool) -> PredictionRow:
    return PredictionRow(
        sample_id=sample_id,
        target_domain=f"{sample_id}.example",
        label=label,
        graph_probability=0.9 if graph_pred else 0.1,
        semantic_probability=0.9 if semantic_pred else 0.1,
        graph_prediction=graph_pred,
        semantic_prediction=semantic_pred,
        graph_context_group=ColdStartGroup.MEDIUM,
        url_length=20,
        semantic_truncated=False,
    )


class TestComputeDisagreement:
    def test_both_correct(self) -> None:
        rows = [_row("a", Label.PHISHING, True, True), _row("b", Label.LEGITIMATE, False, False)]
        report = compute_disagreement(rows)
        assert report.both_correct == 2
        assert report.both_wrong == 0
        assert report.disagreement_count == 0

    def test_both_wrong(self) -> None:
        rows = [_row("a", Label.PHISHING, False, False)]
        report = compute_disagreement(rows)
        assert report.both_wrong == 1
        assert report.graph_false_negatives == 1
        assert report.semantic_false_negatives == 1

    def test_graph_correct_semantic_wrong(self) -> None:
        rows = [_row("a", Label.PHISHING, True, False)]
        report = compute_disagreement(rows)
        assert report.graph_correct_semantic_wrong == 1
        assert report.semantic_false_negatives == 1
        assert report.disagreement_count == 1

    def test_semantic_correct_graph_wrong(self) -> None:
        rows = [_row("a", Label.LEGITIMATE, True, False)]
        report = compute_disagreement(rows)
        assert report.semantic_correct_graph_wrong == 1
        assert report.graph_false_positives == 1

    def test_false_positive_and_negative_counts(self) -> None:
        rows = [
            _row("fp", Label.LEGITIMATE, True, True),  # both false positive
            _row("fn", Label.PHISHING, False, False),  # both false negative
        ]
        report = compute_disagreement(rows)
        assert report.graph_false_positives == 1
        assert report.semantic_false_positives == 1
        assert report.graph_false_negatives == 1
        assert report.semantic_false_negatives == 1

    def test_disagreement_rate(self) -> None:
        rows = [
            _row("a", Label.PHISHING, True, True),
            _row("b", Label.PHISHING, True, False),
            _row("c", Label.LEGITIMATE, False, False),
            _row("d", Label.LEGITIMATE, False, True),
        ]
        report = compute_disagreement(rows)
        assert report.disagreement_count == 2
        assert report.disagreement_rate == 0.5

    def test_empty_input(self) -> None:
        report = compute_disagreement([])
        assert report.total_count == 0
        assert report.disagreement_rate == 0.0

    def test_does_not_assume_complementarity(self) -> None:
        """Identical predictions from both models — zero disagreement,
        proving this module measures rather than assumes complementary
        errors exist."""
        rows = [_row("a", Label.PHISHING, False, False), _row("b", Label.LEGITIMATE, False, False)]
        report = compute_disagreement(rows)
        assert report.disagreement_count == 0
        assert report.graph_correct_semantic_wrong == 0
        assert report.semantic_correct_graph_wrong == 0


class TestCategorizeSamples:
    def test_returns_sample_ids_per_category(self) -> None:
        rows = [
            _row("fp", Label.LEGITIMATE, True, True),
            _row("fn", Label.PHISHING, False, False),
            _row("ok", Label.PHISHING, True, True),
        ]
        ids = categorize_samples(rows)
        assert ids.graph_false_positive_ids == ["fp"]
        assert ids.graph_false_negative_ids == ["fn"]
        assert ids.semantic_false_positive_ids == ["fp"]
        assert ids.semantic_false_negative_ids == ["fn"]

    def test_disagreement_ids(self) -> None:
        rows = [_row("a", Label.PHISHING, True, False), _row("b", Label.PHISHING, True, True)]
        ids = categorize_samples(rows)
        assert ids.disagreement_ids == ["a"]


class TestPredictionOrderInvariance:
    """Spec sections 9 & 11: disagreement/error categories are computed
    *per sample row* — each `PredictionRow` already carries its own label
    and both predictions — so the order rows arrive in cannot change any
    count. If shuffling the rows changed a result, the categorisation would
    be depending on array position. It must not.
    """

    def _rows(self) -> list[PredictionRow]:
        return [
            _row("both-correct-phish", Label.PHISHING, True, True),
            _row("both-wrong-phish", Label.PHISHING, False, False),
            _row("graph-only-right", Label.PHISHING, True, False),
            _row("semantic-only-right", Label.LEGITIMATE, True, False),
            _row("graph-fp", Label.LEGITIMATE, True, False),
            _row("semantic-fn", Label.PHISHING, True, False),
        ]

    def test_compute_disagreement_is_order_invariant(self) -> None:
        import random

        rows = self._rows()
        shuffled = rows[:]
        random.Random(1234).shuffle(shuffled)
        assert shuffled != rows  # the shuffle actually reordered something

        assert compute_disagreement(shuffled) == compute_disagreement(rows)

    def test_categorize_samples_is_order_invariant_as_sets(self) -> None:
        import random

        rows = self._rows()
        shuffled = rows[:]
        random.Random(99).shuffle(shuffled)

        a = categorize_samples(rows)
        b = categorize_samples(shuffled)
        assert set(a.graph_false_positive_ids) == set(b.graph_false_positive_ids)
        assert set(a.graph_false_negative_ids) == set(b.graph_false_negative_ids)
        assert set(a.semantic_false_positive_ids) == set(b.semantic_false_positive_ids)
        assert set(a.semantic_false_negative_ids) == set(b.semantic_false_negative_ids)
        assert set(a.disagreement_ids) == set(b.disagreement_ids)
