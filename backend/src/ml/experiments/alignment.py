"""`align_samples` — the seam that guarantees the graph and semantic
branches are compared on the same underlying samples, not two silently
different subsets.

Both branches start from the same `list[NormalizedSample]` (see
`ml/dataset/normalize.py`). The semantic branch can process any
`NormalizedSample` directly — there is no graph step in that pipeline at
all (see `ml/semantic/__init__.py`). The graph branch needs a `GraphSample`
built for each one first (`ml.dataset.temporal.TemporalSampleBuilder`,
reused here rather than reimplemented), which can fail for a specific
sample — its `GraphProvider` has nothing for that domain, or the target
node doesn't survive temporal filtering. `AlignmentResult` records exactly
which samples each modality could actually process, and nothing here
silently drops a sample that one modality couldn't handle — it's still
present in `normalized_samples_by_id`, just absent from `graph_samples_by_id`.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ml.dataset.graph_provider import GraphProvider
from ml.dataset.temporal import SampleBuildStats, TemporalSampleBuilder
from ml.dataset.types import GraphSample, NormalizedSample


@dataclass(frozen=True)
class AlignmentResult:
    normalized_samples_by_id: dict[str, NormalizedSample]
    graph_samples_by_id: dict[str, GraphSample]
    build_stats: SampleBuildStats
    """Aggregate reasons a sample's graph could be missing — reused
    directly from `TemporalSampleBuilder`, not reimplemented:
    `skipped_no_graph` (the `GraphProvider` had nothing for that domain) and
    `skipped_target_not_in_graph` (the target node didn't survive temporal
    filtering)."""
    semantic_invalid_ids: frozenset[str] = field(default_factory=frozenset)
    """Always empty in this milestone: by the time a `NormalizedSample`
    exists, `normalize_url` has already succeeded, so the semantic branch
    can always tokenize it — there is no additional failure mode today.
    Kept as a real field, not silently omitted, so a future semantic
    precondition (e.g. a hostname the tokenizer genuinely can't handle)
    has somewhere to report itself without changing this type's shape.
    """

    @property
    def graph_available_ids(self) -> frozenset[str]:
        return frozenset(self.graph_samples_by_id)

    @property
    def semantic_available_ids(self) -> frozenset[str]:
        return frozenset(self.normalized_samples_by_id) - self.semantic_invalid_ids

    @property
    def joint_available_ids(self) -> frozenset[str]:
        return self.graph_available_ids & self.semantic_available_ids


def align_samples(normalized_samples: list[NormalizedSample], graph_provider: GraphProvider) -> AlignmentResult:
    graph_samples, stats = TemporalSampleBuilder(graph_provider).build(normalized_samples)
    return AlignmentResult(
        normalized_samples_by_id={sample.sample_id: sample for sample in normalized_samples},
        graph_samples_by_id={sample.sample_id: sample for sample in graph_samples},
        build_stats=stats,
    )
