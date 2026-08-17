"""Binary classification metrics for the graph-only evaluation.

Pure Python — no `sklearn`, no `numpy` import of our own (this project
already carries `numpy` transitively through `torch`, but declaring a
dependency on it just for metrics would be exactly the kind of
not-actually-needed addition the "minimal new deps" discipline this
project follows exists to prevent; see `backend/README.md`). Small
per-investigation-scale evaluation sets don't need a vectorized
implementation.

Accuracy is deliberately not this module's headline metric — see
`ClassificationMetrics`'s docstring — because phishing datasets are
routinely imbalanced and accuracy rewards a model that just predicts the
majority class. `ClassificationMetrics.accuracy` still exists (dropping it
entirely would just make a caller recompute it elsewhere), it's simply not
what selection/reporting should optimize.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ConfusionMatrix:
    true_positive: int
    false_positive: int
    true_negative: int
    false_negative: int

    @property
    def total(self) -> int:
        return self.true_positive + self.false_positive + self.true_negative + self.false_negative

    @property
    def positive_count(self) -> int:
        return self.true_positive + self.false_negative

    @property
    def negative_count(self) -> int:
        return self.true_negative + self.false_positive


@dataclass(frozen=True)
class ClassificationMetrics:
    """`precision`/`recall`/`f1` are the primary metrics for this project's
    imbalance-prone task (see module docstring); `roc_auc`/`pr_auc` are
    threshold-independent summaries and `None` when undefined (a split with
    only one class present — `roc_auc`/`pr_auc` have no meaning without
    both). `accuracy` is reported for completeness only."""

    confusion_matrix: ConfusionMatrix
    precision: float
    recall: float
    f1: float
    accuracy: float
    roc_auc: float | None
    pr_auc: float | None
    threshold: float


def confusion_matrix_at_threshold(probabilities: list[float], labels: list[int], threshold: float) -> ConfusionMatrix:
    """`labels` are `0`/`1` (legitimate/phishing — the positive class is
    always phishing throughout this module, consistent with `Label.PHISHING`).
    A probability `>= threshold` is predicted positive."""
    if len(probabilities) != len(labels):
        raise ValueError(f"probabilities ({len(probabilities)}) and labels ({len(labels)}) must be the same length")

    tp = fp = tn = fn = 0
    for probability, label in zip(probabilities, labels, strict=True):
        predicted_positive = probability >= threshold
        actual_positive = bool(label)
        if predicted_positive and actual_positive:
            tp += 1
        elif predicted_positive and not actual_positive:
            fp += 1
        elif not predicted_positive and actual_positive:
            fn += 1
        else:
            tn += 1
    return ConfusionMatrix(true_positive=tp, false_positive=fp, true_negative=tn, false_negative=fn)


def precision_recall_f1(cm: ConfusionMatrix) -> tuple[float, float, float]:
    precision = cm.true_positive / (cm.true_positive + cm.false_positive) if (cm.true_positive + cm.false_positive) else 0.0
    recall = cm.true_positive / (cm.true_positive + cm.false_negative) if (cm.true_positive + cm.false_negative) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return precision, recall, f1


def fractional_ranks(values: list[float]) -> list[float]:
    """Average (fractional) rank of each value, 1-indexed — ties share the
    mean of the ranks they'd occupy, the standard tie-handling rule the
    Mann-Whitney-U form of ROC-AUC below depends on.

    Public (not module-private) because it's a generic ranking utility, not
    ROC-AUC-specific — `ml.experiments.stats` reuses it directly for rank
    (Spearman) correlation rather than a second implementation of the same
    tie-breaking rule.
    """
    order = sorted(range(len(values)), key=lambda i: values[i])
    ranks = [0.0] * len(values)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and values[order[j + 1]] == values[order[i]]:
            j += 1
        average_rank = (i + j) / 2 + 1  # 1-indexed
        for k in range(i, j + 1):
            ranks[order[k]] = average_rank
        i = j + 1
    return ranks


def roc_auc(probabilities: list[float], labels: list[int]) -> float | None:
    """Mann-Whitney-U formulation: `AUC = (sum of positive-class ranks -
    n_pos*(n_pos+1)/2) / (n_pos * n_neg)`, using average ranks for ties.
    Equivalent to the probability a randomly chosen positive scores higher
    than a randomly chosen negative. `None` when `labels` is all one class
    — ROC-AUC is undefined there, not `0.0` or `1.0`.
    """
    n_pos = sum(1 for label in labels if label)
    n_neg = len(labels) - n_pos
    if n_pos == 0 or n_neg == 0:
        return None

    ranks = fractional_ranks(probabilities)
    sum_positive_ranks = sum(rank for rank, label in zip(ranks, labels, strict=True) if label)
    auc = (sum_positive_ranks - n_pos * (n_pos + 1) / 2) / (n_pos * n_neg)
    return round(auc, 6)


def pr_auc(probabilities: list[float], labels: list[int]) -> float | None:
    """Trapezoidal-rule area under the precision-recall curve, evaluated at
    every distinct probability value as a threshold (descending). This is a
    documented approximation, not the "interpolated average precision"
    convention `sklearn.metrics.average_precision_score` uses by default —
    the two can differ slightly, particularly on small sample counts;
    trapezoidal integration was chosen here for its directness (no separate
    interpolation rule to also document and test) given this milestone
    explicitly isn't chasing a tuned benchmark number. `None` when `labels`
    is all one class, same as `roc_auc`.
    """
    n_pos = sum(1 for label in labels if label)
    if n_pos == 0 or n_pos == len(labels):
        return None

    thresholds = sorted(set(probabilities), reverse=True)
    points: list[tuple[float, float]] = [(0.0, 1.0)]  # (recall, precision) — start at recall=0
    for threshold in thresholds:
        cm = confusion_matrix_at_threshold(probabilities, labels, threshold)
        precision, recall, _ = precision_recall_f1(cm)
        points.append((recall, precision))
    points.append((1.0, n_pos / len(labels)))  # recall=1 endpoint, precision = base rate

    points.sort(key=lambda p: p[0])
    area = 0.0
    for (r0, p0), (r1, p1) in zip(points, points[1:], strict=False):
        area += (r1 - r0) * (p0 + p1) / 2
    return round(area, 6)


def evaluate(probabilities: list[float], labels: list[int], *, threshold: float) -> ClassificationMetrics:
    cm = confusion_matrix_at_threshold(probabilities, labels, threshold)
    precision, recall, f1 = precision_recall_f1(cm)
    accuracy = (cm.true_positive + cm.true_negative) / cm.total if cm.total else 0.0
    return ClassificationMetrics(
        confusion_matrix=cm,
        precision=round(precision, 6),
        recall=round(recall, 6),
        f1=round(f1, 6),
        accuracy=round(accuracy, 6),
        roc_auc=roc_auc(probabilities, labels),
        pr_auc=pr_auc(probabilities, labels),
        threshold=threshold,
    )
