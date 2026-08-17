"""Descriptive statistics comparing the two modalities' outputs —
correlation and a lightweight, optional calibration diagnostic. Purely
descriptive, per this milestone's spec: nothing here decides whether
fusion is justified, it just measures what's actually there.

No new dependency: reuses `ml.graphsage.metrics.fractional_ranks` (already
promoted to public for exactly this reuse) rather than a second ranking
implementation, and everything else is plain Python arithmetic — the same
"no `numpy`/`sklearn` of this project's own" discipline `ml.graphsage.metrics`
already follows.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from ml.graphsage.metrics import fractional_ranks


@dataclass(frozen=True)
class CorrelationReport:
    pearson: float | None
    """`None` when either series has zero variance (a constant series has
    an undefined correlation, not `0.0`)."""
    spearman: float | None
    agreement_rate: float
    """Fraction of samples where the two models' *thresholded predictions*
    (not raw probabilities) agree — `1.0` means the models always reach
    the same predicted verdict, whatever their probabilities' magnitudes."""
    sample_count: int


def _pearson(x: list[float], y: list[float]) -> float | None:
    n = len(x)
    if n == 0:
        return None
    mean_x = sum(x) / n
    mean_y = sum(y) / n
    numerator = sum((xi - mean_x) * (yi - mean_y) for xi, yi in zip(x, y, strict=True))
    variance_x = sum((xi - mean_x) ** 2 for xi in x)
    variance_y = sum((yi - mean_y) ** 2 for yi in y)
    denominator = math.sqrt(variance_x * variance_y)
    if denominator == 0:
        return None
    return round(numerator / denominator, 6)


def pearson_correlation(x: list[float], y: list[float]) -> float | None:
    if len(x) != len(y):
        raise ValueError(f"x ({len(x)}) and y ({len(y)}) must be the same length")
    return _pearson(x, y)


def spearman_correlation(x: list[float], y: list[float]) -> float | None:
    """Pearson correlation of the two series' fractional ranks — the
    standard way to express Spearman's rank correlation without a separate
    formula, and consistent (tie-handling included) with how this project
    already ranks values for ROC-AUC."""
    if len(x) != len(y):
        raise ValueError(f"x ({len(x)}) and y ({len(y)}) must be the same length")
    if not x:
        return None
    return _pearson(fractional_ranks(x), fractional_ranks(y))


def agreement_rate(graph_predictions: list[bool], semantic_predictions: list[bool]) -> float:
    if len(graph_predictions) != len(semantic_predictions):
        raise ValueError("prediction lists must be the same length")
    if not graph_predictions:
        return 0.0
    agreements = sum(1 for g, s in zip(graph_predictions, semantic_predictions, strict=True) if g == s)
    return round(agreements / len(graph_predictions), 6)


def compute_correlation(
    graph_probabilities: list[float],
    semantic_probabilities: list[float],
    graph_predictions: list[bool],
    semantic_predictions: list[bool],
) -> CorrelationReport:
    return CorrelationReport(
        pearson=pearson_correlation(graph_probabilities, semantic_probabilities),
        spearman=spearman_correlation(graph_probabilities, semantic_probabilities),
        agreement_rate=agreement_rate(graph_predictions, semantic_predictions),
        sample_count=len(graph_probabilities),
    )


@dataclass(frozen=True)
class ReliabilityBin:
    bin_start: float
    bin_end: float
    mean_predicted_probability: float | None
    observed_frequency: float | None
    count: int


@dataclass(frozen=True)
class CalibrationDiagnostic:
    """An optional, deliberately simple diagnostic — not a calibration
    framework. `brier_score` is the mean squared error between a
    probability and the binary outcome (lower is better, `0.0` is perfect,
    `1.0` is worst-possible); `reliability_bins` group predictions into
    fixed-width probability buckets and compare each bucket's mean
    predicted probability against its observed positive rate — a
    well-calibrated model's buckets sit near the diagonal
    (`mean_predicted_probability ≈ observed_frequency`), but this is a
    read-only diagnostic, not a claim of calibration either way. See
    `evaluate_calibration`'s note when this isn't computed at all.
    """

    brier_score: float
    reliability_bins: list[ReliabilityBin]
    note: str = "Probability calibration not evaluated as a formal claim — this is a descriptive diagnostic only."


def brier_score(probabilities: list[float], labels: list[int]) -> float:
    if not probabilities:
        raise ValueError("cannot compute a Brier score over zero samples")
    total = sum((p - label) ** 2 for p, label in zip(probabilities, labels, strict=True))
    return round(total / len(probabilities), 6)


def reliability_bins(probabilities: list[float], labels: list[int], *, num_bins: int = 10) -> list[ReliabilityBin]:
    bins: list[ReliabilityBin] = []
    width = 1.0 / num_bins
    for i in range(num_bins):
        bin_start = round(i * width, 6)
        bin_end = round((i + 1) * width, 6)
        in_bin = [
            (p, label)
            for p, label in zip(probabilities, labels, strict=True)
            if (bin_start <= p < bin_end) or (i == num_bins - 1 and p == bin_end)
        ]
        if not in_bin:
            bins.append(ReliabilityBin(bin_start, bin_end, None, None, 0))
            continue
        mean_probability = sum(p for p, _ in in_bin) / len(in_bin)
        observed_frequency = sum(label for _, label in in_bin) / len(in_bin)
        bins.append(ReliabilityBin(bin_start, bin_end, round(mean_probability, 6), round(observed_frequency, 6), len(in_bin)))
    return bins


def evaluate_calibration(probabilities: list[float], labels: list[int], *, num_bins: int = 10) -> CalibrationDiagnostic:
    return CalibrationDiagnostic(
        brier_score=brier_score(probabilities, labels),
        reliability_bins=reliability_bins(probabilities, labels, num_bins=num_bins),
    )
