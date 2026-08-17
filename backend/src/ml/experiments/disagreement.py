"""Error and disagreement analysis over the joint test subset — whether the
two modalities make *complementary* mistakes, measured rather than assumed.
If they're wrong about exactly the same samples, fusion has little room to
help; if their errors barely overlap, that's the case for it. This module
only measures; it draws no fusion conclusion itself (see this milestone's
scope — no fusion gate here).
"""

from __future__ import annotations

from dataclasses import dataclass

from ml.dataset.labels import Label
from ml.experiments.predictions import PredictionRow


@dataclass(frozen=True)
class DisagreementReport:
    total_count: int

    graph_false_positives: int
    graph_false_negatives: int
    semantic_false_positives: int
    semantic_false_negatives: int

    both_correct: int
    both_wrong: int
    graph_correct_semantic_wrong: int
    """The complementarity signal fusion would need: cases the graph
    branch gets right that the semantic branch misses."""
    semantic_correct_graph_wrong: int
    """The mirror case: semantic right, graph wrong."""

    disagreement_count: int
    """`graph_prediction != semantic_prediction`, regardless of which (if
    either) is correct — a broader signal than the correct/wrong split
    above, useful on its own for "how often would fusion even have a
    disagreement to resolve"."""
    disagreement_rate: float


@dataclass(frozen=True)
class ErrorSampleIds:
    """Which specific samples fall into each error/disagreement category —
    the per-sample counterpart to `DisagreementReport`'s counts, so a later
    analysis (or a fusion experiment) can look up the actual rows without
    recomputing anything."""

    graph_false_positive_ids: list[str]
    graph_false_negative_ids: list[str]
    semantic_false_positive_ids: list[str]
    semantic_false_negative_ids: list[str]
    disagreement_ids: list[str]


def categorize_samples(rows: list[PredictionRow]) -> ErrorSampleIds:
    graph_fp: list[str] = []
    graph_fn: list[str] = []
    semantic_fp: list[str] = []
    semantic_fn: list[str] = []
    disagreements: list[str] = []

    for row in rows:
        is_phishing = row.label is Label.PHISHING
        if row.graph_prediction and not is_phishing:
            graph_fp.append(row.sample_id)
        elif not row.graph_prediction and is_phishing:
            graph_fn.append(row.sample_id)
        if row.semantic_prediction and not is_phishing:
            semantic_fp.append(row.sample_id)
        elif not row.semantic_prediction and is_phishing:
            semantic_fn.append(row.sample_id)
        if row.graph_prediction != row.semantic_prediction:
            disagreements.append(row.sample_id)

    return ErrorSampleIds(
        graph_false_positive_ids=graph_fp,
        graph_false_negative_ids=graph_fn,
        semantic_false_positive_ids=semantic_fp,
        semantic_false_negative_ids=semantic_fn,
        disagreement_ids=disagreements,
    )


def compute_disagreement(rows: list[PredictionRow]) -> DisagreementReport:
    total = len(rows)
    graph_fp = graph_fn = semantic_fp = semantic_fn = 0
    both_correct = both_wrong = graph_correct_semantic_wrong = semantic_correct_graph_wrong = 0
    disagreement_count = 0

    for row in rows:
        is_phishing = row.label is Label.PHISHING

        graph_correct = row.graph_prediction == is_phishing
        semantic_correct = row.semantic_prediction == is_phishing

        if row.graph_prediction and not is_phishing:
            graph_fp += 1
        elif not row.graph_prediction and is_phishing:
            graph_fn += 1

        if row.semantic_prediction and not is_phishing:
            semantic_fp += 1
        elif not row.semantic_prediction and is_phishing:
            semantic_fn += 1

        if graph_correct and semantic_correct:
            both_correct += 1
        elif not graph_correct and not semantic_correct:
            both_wrong += 1
        elif graph_correct and not semantic_correct:
            graph_correct_semantic_wrong += 1
        else:
            semantic_correct_graph_wrong += 1

        if row.graph_prediction != row.semantic_prediction:
            disagreement_count += 1

    return DisagreementReport(
        total_count=total,
        graph_false_positives=graph_fp,
        graph_false_negatives=graph_fn,
        semantic_false_positives=semantic_fp,
        semantic_false_negatives=semantic_fn,
        both_correct=both_correct,
        both_wrong=both_wrong,
        graph_correct_semantic_wrong=graph_correct_semantic_wrong,
        semantic_correct_graph_wrong=semantic_correct_graph_wrong,
        disagreement_count=disagreement_count,
        disagreement_rate=round(disagreement_count / total, 6) if total else 0.0,
    )
