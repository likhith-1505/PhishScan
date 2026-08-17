"""Coverage statistics — how many samples in a given set (typically the
test split) each modality could actually evaluate, computed from an
`AlignmentResult` (see `alignment.py`). Never hidden, never inferred from
metric counts after the fact.
"""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass

from ml.experiments.alignment import AlignmentResult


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


def compute_coverage(alignment: AlignmentResult, sample_ids: Collection[str]) -> CoverageReport:
    ids = frozenset(sample_ids)
    graph_ids = alignment.graph_available_ids & ids
    semantic_ids = alignment.semantic_available_ids & ids
    joint_ids = graph_ids & semantic_ids

    return CoverageReport(
        total_count=len(ids),
        graph_available_count=len(graph_ids),
        semantic_available_count=len(semantic_ids),
        joint_available_count=len(joint_ids),
        graph_missing_count=len(ids - graph_ids),
        semantic_invalid_count=len(ids - semantic_ids),
        graph_only_count=len(graph_ids - semantic_ids),
        semantic_only_count=len(semantic_ids - graph_ids),
    )
