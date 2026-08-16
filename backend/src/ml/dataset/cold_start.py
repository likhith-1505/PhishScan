"""Cold-start / graph-density evaluation groups.

Stratifies `GraphSample`s by how much infrastructure context their target
domain actually has — never by label. This is what lets evaluation report
"how well does the graph-only model do on a domain we know almost nothing
about" separately from "how well does it do on a domain with a rich,
well-observed infrastructure footprint", which is exactly the diagnostic a
later confidence-aware fusion gate needs (see `services/detection/fusion.py`'s
existing `graph_weight` scaling, which this is the training-time analogue
of).

Reuses `services.graph.context.GraphContextCalculator` — the same
neighbour-counting logic the live investigation pipeline already computes
per investigation — rather than a second, parallel implementation.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from domain.infrastructure.identity import domain_node_id
from ml.dataset.types import GraphSample
from services.graph.context import GraphContextCalculator

_calculator = GraphContextCalculator()


class ColdStartGroup(StrEnum):
    ZERO = "zero"
    """The target domain has no directly-connected neighbours at all —
    the true cold-start case: only the domain's own node-level features are
    available, nothing from its infrastructure."""
    SPARSE = "sparse"
    MEDIUM = "medium"
    DENSE = "dense"


@dataclass(frozen=True)
class ColdStartThresholds:
    """Fixed, documented default thresholds on `neighbour_count` (the
    target domain's direct-neighbour count) — deliberately simple round
    numbers, not tuned against any dataset. `derive_from_distribution`
    below is the alternative this milestone's spec also allows: thresholds
    picked from a real dataset's own neighbour-count quantiles."""

    sparse_max: int = 2
    """`neighbour_count` in `[1, sparse_max]` -> SPARSE."""
    medium_max: int = 5
    """`neighbour_count` in `[sparse_max + 1, medium_max]` -> MEDIUM;
    anything above -> DENSE. `neighbour_count == 0` is always ZERO,
    regardless of these thresholds."""


_DEFAULT_THRESHOLDS = ColdStartThresholds()


def neighbour_count_of(sample: GraphSample) -> int:
    context = _calculator.calculate(sample.graph, domain_node_id(sample.target_domain))
    return context.neighbour_count


def classify(neighbour_count: int, thresholds: ColdStartThresholds = _DEFAULT_THRESHOLDS) -> ColdStartGroup:
    if neighbour_count <= 0:
        return ColdStartGroup.ZERO
    if neighbour_count <= thresholds.sparse_max:
        return ColdStartGroup.SPARSE
    if neighbour_count <= thresholds.medium_max:
        return ColdStartGroup.MEDIUM
    return ColdStartGroup.DENSE


def stratify_samples(
    samples: list[GraphSample], thresholds: ColdStartThresholds = _DEFAULT_THRESHOLDS
) -> dict[ColdStartGroup, list[GraphSample]]:
    groups: dict[ColdStartGroup, list[GraphSample]] = {group: [] for group in ColdStartGroup}
    for sample in samples:
        groups[classify(neighbour_count_of(sample), thresholds)].append(sample)
    return groups


def derive_thresholds_from_distribution(samples: list[GraphSample]) -> ColdStartThresholds:
    """Thresholds at the (roughly) 33rd/66th percentile of `samples`'
    nonzero neighbour counts — the "derived from the actual test
    distribution" option this milestone's spec also permits, for a caller
    with a real dataset who wants density-relative rather than
    absolute-count buckets. Falls back to the fixed defaults if there
    aren't enough nonzero-neighbour samples to derive a meaningful quantile
    from (fewer than 3).
    """
    nonzero = sorted(n for s in samples if (n := neighbour_count_of(s)) > 0)
    if len(nonzero) < 3:
        return _DEFAULT_THRESHOLDS
    sparse_max = nonzero[len(nonzero) // 3]
    medium_max = nonzero[(2 * len(nonzero)) // 3]
    if medium_max <= sparse_max:
        medium_max = sparse_max + 1
    return ColdStartThresholds(sparse_max=sparse_max, medium_max=medium_max)
