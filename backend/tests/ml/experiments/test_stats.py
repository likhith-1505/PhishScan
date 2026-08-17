from __future__ import annotations

import pytest

from ml.experiments.stats import (
    agreement_rate,
    brier_score,
    compute_correlation,
    evaluate_calibration,
    pearson_correlation,
    reliability_bins,
    spearman_correlation,
)


class TestPearsonCorrelation:
    def test_perfectly_correlated_series(self) -> None:
        assert pearson_correlation([1.0, 2.0, 3.0], [1.0, 2.0, 3.0]) == 1.0

    def test_perfectly_anti_correlated_series(self) -> None:
        assert pearson_correlation([1.0, 2.0, 3.0], [3.0, 2.0, 1.0]) == -1.0

    def test_constant_series_is_undefined(self) -> None:
        assert pearson_correlation([1.0, 1.0, 1.0], [1.0, 2.0, 3.0]) is None

    def test_mismatched_lengths_raise(self) -> None:
        with pytest.raises(ValueError, match="same length"):
            pearson_correlation([1.0], [1.0, 2.0])


class TestSpearmanCorrelation:
    def test_monotonic_but_nonlinear_relationship_is_perfectly_rank_correlated(self) -> None:
        x = [1.0, 2.0, 3.0, 4.0]
        y = [1.0, 4.0, 9.0, 16.0]  # x^2 — nonlinear, but monotonic
        assert spearman_correlation(x, y) == 1.0

    def test_empty_series_returns_none(self) -> None:
        assert spearman_correlation([], []) is None


class TestAgreementRate:
    def test_full_agreement(self) -> None:
        assert agreement_rate([True, False, True], [True, False, True]) == 1.0

    def test_full_disagreement(self) -> None:
        assert agreement_rate([True, True], [False, False]) == 0.0

    def test_partial_agreement(self) -> None:
        assert agreement_rate([True, False, True, False], [True, False, False, True]) == 0.5

    def test_empty_input(self) -> None:
        assert agreement_rate([], []) == 0.0


class TestComputeCorrelation:
    def test_bundles_all_three_measures(self) -> None:
        report = compute_correlation([0.1, 0.9], [0.2, 0.8], [False, True], [False, True])
        assert report.pearson == 1.0
        assert report.spearman == 1.0
        assert report.agreement_rate == 1.0
        assert report.sample_count == 2


class TestBrierScore:
    def test_perfect_predictions_give_zero(self) -> None:
        assert brier_score([1.0, 0.0], [1, 0]) == 0.0

    def test_worst_predictions_give_one(self) -> None:
        assert brier_score([0.0, 1.0], [1, 0]) == 1.0

    def test_uncertain_predictions_give_intermediate_score(self) -> None:
        score = brier_score([0.5, 0.5], [1, 0])
        assert score == 0.25

    def test_empty_input_raises(self) -> None:
        with pytest.raises(ValueError, match="zero samples"):
            brier_score([], [])


class TestReliabilityBins:
    def test_bins_cover_the_full_probability_range(self) -> None:
        bins = reliability_bins([0.05, 0.95], [0, 1], num_bins=10)
        assert len(bins) == 10
        assert bins[0].bin_start == 0.0
        assert bins[-1].bin_end == 1.0

    def test_empty_bins_report_none_not_a_crash(self) -> None:
        bins = reliability_bins([0.05], [0], num_bins=10)
        empty_bins = [b for b in bins if b.count == 0]
        assert len(empty_bins) == 9
        assert all(b.mean_predicted_probability is None for b in empty_bins)

    def test_a_bin_with_data_reports_mean_and_observed_frequency(self) -> None:
        bins = reliability_bins([0.15, 0.19], [1, 0], num_bins=10)
        matching_bin = next(b for b in bins if b.count == 2)
        assert matching_bin.mean_predicted_probability == pytest.approx(0.17)
        assert matching_bin.observed_frequency == pytest.approx(0.5)


class TestEvaluateCalibration:
    def test_returns_a_diagnostic_with_an_explicit_non_claim_note(self) -> None:
        diagnostic = evaluate_calibration([0.1, 0.9], [0, 1])
        assert diagnostic.brier_score == 0.01
        assert len(diagnostic.reliability_bins) == 10
        assert "not evaluated" in diagnostic.note.lower() or "diagnostic" in diagnostic.note.lower()
