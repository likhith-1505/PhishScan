"""Coverage statistics — how many samples in a given set (typically the
test split) each modality could actually evaluate, computed from an
`AlignmentResult` (see `alignment.py`). Never hidden, never inferred from
metric counts after the fact.
"""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass

from ml.experiments.alignment import AlignmentResult
from ml.experiments.errors import ComparisonError, ComparisonErrorCode


@dataclass(frozen=True)
class CoverageReport:
    total_count: int
    graph_available_count: int
    semantic_available_count: int
    joint_available_count: int
    """The primary-comparison subset: samples both modalities could
    evaluate. See `experiment.py` for why the headline comparison uses
    this, not either modality's full available set."""
    graph_missing_count: int
    semantic_invalid_count: int
    graph_only_count: int
    """Available to the graph model but not the semantic one — expect
    `0` today (see `AlignmentResult.semantic_invalid_ids`'s docstring)."""
    semantic_only_count: int
    """Available to the semantic model but not the graph one — the
    expected, common case: a domain a `GraphProvider` has nothing for."""
    neither_available_count: int
    """Samples *neither* modality could evaluate. Always `0` today (the
    semantic branch can evaluate every `NormalizedSample` — see
    `AlignmentResult.semantic_invalid_ids`), but represented explicitly so
    the accounting invariant is checkable rather than merely implied:
    `joint + graph_only + semantic_only + neither == total`, exactly, with
    the four buckets disjoint. `compute_coverage` enforces it."""


def compute_coverage(alignment: AlignmentResult, sample_ids: Collection[str]) -> CoverageReport:
    ids = frozenset(sample_ids)
    graph_ids = alignment.graph_available_ids & ids
    semantic_ids = alignment.semantic_available_ids & ids
    joint_ids = graph_ids & semantic_ids
    graph_only_ids = graph_ids - semantic_ids
    semantic_only_ids = semantic_ids - graph_ids
    neither_ids = ids - graph_ids - semantic_ids

    report = CoverageReport(
        total_count=len(ids),
        graph_available_count=len(graph_ids),
        semantic_available_count=len(semantic_ids),
        joint_available_count=len(joint_ids),
        graph_missing_count=len(ids - graph_ids),
        semantic_invalid_count=len(ids - semantic_ids),
        graph_only_count=len(graph_only_ids),
        semantic_only_count=len(semantic_only_ids),
        neither_available_count=len(neither_ids),
    )

    # Accounting invariant: every sample falls into exactly one of the four
    # disjoint buckets. These sets are disjoint and exhaustive by
    # construction, so a mismatch here is a bug in this function (or in
    # `AlignmentResult`'s id sets), never a data condition to tolerate.
    accounted = (
        report.joint_available_count
        + report.graph_only_count
        + report.semantic_only_count
        + report.neither_available_count
    )
    if accounted != report.total_count:
        raise ComparisonError(
            ComparisonErrorCode.ALIGNMENT_MISMATCH,
            f"coverage accounting does not balance: joint({report.joint_available_count}) + "
            f"graph_only({report.graph_only_count}) + semantic_only({report.semantic_only_count}) + "
            f"neither({report.neither_available_count}) = {accounted}, expected total {report.total_count}",
        )
    return report
