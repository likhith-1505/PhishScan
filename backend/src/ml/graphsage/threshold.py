"""Decision threshold selection — kept strictly separate from the model's
raw output.

`GraphOnlyModel.predict_proba()` returns a probability, not a decision.
`0.5` is not treated as a scientifically special cutoff anywhere in this
module; a threshold is something chosen deliberately, on the validation
set, against a documented criterion, then frozen before it ever touches
test data — see `experiment.py::run_experiment`, which is the only place
`select_threshold` is called and only ever with validation-split
probabilities/labels.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from ml.graphsage.metrics import ClassificationMetrics, evaluate


class ThresholdCriterion(StrEnum):
    MAX_F1 = "max_f1"
    """The threshold that maximizes F1 on the validation set — this
    project's default: F1 balances precision and recall without needing a
    separately-chosen target, appropriate when there's no externally given
    operating requirement yet."""

    TARGET_RECALL = "target_recall"
    """The highest threshold that still achieves at least `target_recall`
    recall on the validation set (maximizing precision subject to that
    floor) — appropriate once there's an actual operating requirement, e.g.
    "must catch at least 90% of phishing samples"."""


@dataclass(frozen=True)
class ThresholdSelection:
    threshold: float
    criterion: ThresholdCriterion
    target_recall: float | None
    target_recall_achieved: bool
    """`True` unless `criterion` is `TARGET_RECALL` and no candidate
    threshold reached it on the validation set — in that case `threshold`
    falls back to the lowest candidate (maximizing recall), and this is
    `False` so a caller/report can see the target wasn't actually met
    rather than silently trusting a threshold that doesn't do what it
    claims."""
    validation_metrics: ClassificationMetrics


def select_threshold(
    probabilities: list[float],
    labels: list[int],
    *,
    criterion: ThresholdCriterion = ThresholdCriterion.MAX_F1,
    target_recall: float = 0.9,
) -> ThresholdSelection:
    if not probabilities:
        raise ValueError("cannot select a threshold from an empty validation set")

    candidates = sorted(set(probabilities))

    if criterion is ThresholdCriterion.MAX_F1:
        best_threshold = candidates[0]
        best_f1 = -1.0
        for threshold in candidates:
            f1 = evaluate(probabilities, labels, threshold=threshold).f1
            if f1 > best_f1:
                best_f1 = f1
                best_threshold = threshold
        metrics = evaluate(probabilities, labels, threshold=best_threshold)
        return ThresholdSelection(
            threshold=best_threshold,
            criterion=criterion,
            target_recall=None,
            target_recall_achieved=True,
            validation_metrics=metrics,
        )

    # TARGET_RECALL: highest threshold that still meets the recall floor.
    qualifying = [t for t in candidates if evaluate(probabilities, labels, threshold=t).recall >= target_recall]
    achieved = bool(qualifying)
    chosen = max(qualifying) if qualifying else min(candidates)
    metrics = evaluate(probabilities, labels, threshold=chosen)
    return ThresholdSelection(
        threshold=chosen,
        criterion=criterion,
        target_recall=target_recall,
        target_recall_achieved=achieved,
        validation_metrics=metrics,
    )
