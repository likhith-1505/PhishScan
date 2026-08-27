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

from collections import Counter
from dataclasses import dataclass, field

from ml.dataset.graph_provider import GraphProvider
from ml.dataset.temporal import SampleBuildStats, TemporalSampleBuilder
from ml.dataset.types import GraphSample, NormalizedSample
from ml.experiments.errors import ComparisonError, ComparisonErrorCode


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


def reject_duplicate_sample_ids(normalized_samples: list[NormalizedSample]) -> None:
    """Every `NormalizedSample.sample_id` must be unique.

    `align_samples` (and every id-keyed structure the comparison builds
    afterwards — `normalized_samples_by_id`, `graph_samples_by_id`, the
    per-id probability joins, the manifest, the prediction rows) treats
    `sample_id` as the identity two modalities are compared on. Two samples
    sharing an id is not something to silently repair by keeping one: it
    means the dataset's own identity is ambiguous (a source emitting a
    non-unique record id, say — see `normalize._derive_sample_id`), and
    every count and metric downstream would be quietly wrong. Rejected here,
    loudly, with the offending ids named.
    """
    counts = Counter(sample.sample_id for sample in normalized_samples)
    duplicates = sorted(sample_id for sample_id, n in counts.items() if n > 1)
    if duplicates:
        shown = ", ".join(duplicates[:5])
        more = f" (+{len(duplicates) - 5} more)" if len(duplicates) > 5 else ""
        raise ComparisonError(
            ComparisonErrorCode.DUPLICATE_SAMPLE_ID,
            f"{len(duplicates)} sample_id(s) appear on more than one NormalizedSample: {shown}{more} — "
            "sample identity must be unique for graph/semantic alignment to be meaningful",
        )


def align_samples(normalized_samples: list[NormalizedSample], graph_provider: GraphProvider) -> AlignmentResult:
    reject_duplicate_sample_ids(normalized_samples)
    graph_samples, stats = TemporalSampleBuilder(graph_provider).build(normalized_samples)
    return AlignmentResult(
        normalized_samples_by_id={sample.sample_id: sample for sample in normalized_samples},
        graph_samples_by_id={sample.sample_id: sample for sample in graph_samples},
        build_stats=stats,
    )
