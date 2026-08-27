"""`graph_at_time` and `TemporalSampleBuilder` — the pipeline's core
leakage-prevention boundary.

`graph_at_time(graph, reference_time)` is the *product-graph-level* twin of
`ml.graphsage.features.GraphFeatureEncoder`'s own temporal filtering: both
reuse the exact same `is_observed_by` rule (see `ml/graphsage/features.py`)
so there is exactly one definition of "was this observed by time T" in the
codebase, not two that could quietly drift apart. This module's version
operates on a plain `InfrastructureGraph` — before feature encoding — which
is what a `GraphSample` actually stores, and what `cold_start.py` and
`overlap.py` need to reason about (graph context, node/edge membership)
without going through `ml.graphsage`'s tensor pipeline at all.

`TemporalSampleBuilder` is the "Temporal Sample Builder" stage from this
milestone's spec: `NormalizedSample -> GraphProvider.get_graph() ->
graph_at_time() -> GraphSample`. A provider is free to hand back a graph
containing evidence from any time — including the future relative to a
sample's `reference_time` — and this is the one place that gets cut down to
what was actually knowable at `reference_time`. See
`tests/ml/dataset/test_temporal.py`'s adversarial leakage test for the
concrete proof this actually happens.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime

from domain.infrastructure.identity import domain_node_id
from domain.infrastructure.models import InfrastructureGraph
from ml.dataset.errors import DatasetError, DatasetErrorCode
from ml.dataset.graph_provider import GraphProvider
from ml.dataset.types import GraphSample, NormalizedSample
from ml.graphsage.features import is_observed_by

logger = logging.getLogger("phishscan.ml.dataset")


@dataclass(frozen=True)
class TemporalFilterResult:
    graph: InfrastructureGraph
    excluded_node_count: int
    excluded_edge_count: int


def graph_at_time(graph: InfrastructureGraph, reference_time: datetime) -> TemporalFilterResult:
    """`graph`, restricted to nodes/edges *proven* observable at or before
    `reference_time` — never the reverse.

    A node or edge with `first_seen is None` is excluded (see
    `is_observed_by`): an entity with no observation date cannot be shown to
    have existed at `reference_time`, and admitting it into a historical
    reconstruction makes it indistinguishable from evidence that genuinely
    predates that instant.

    An edge is kept only if it is itself observed by `reference_time` *and*
    both of its endpoints survived the node filter, so a filtered-out node
    can never leave a dangling edge behind, and a relationship is never
    inferred from the mere co-existence of its endpoints.

    Exclusions are counted rather than hidden — see `TemporalFilterResult` —
    so a caller can see how much of a graph was unusable at `reference_time`
    instead of discovering a silently thinner sample later.
    """
    visible_nodes = [n for n in graph.nodes if is_observed_by(n.first_seen, reference_time)]
    visible_ids = {n.id for n in visible_nodes}
    visible_edges = [
        e
        for e in graph.edges
        if is_observed_by(e.first_seen, reference_time) and e.source in visible_ids and e.target in visible_ids
    ]
    return TemporalFilterResult(
        graph=InfrastructureGraph(nodes=visible_nodes, edges=visible_edges),
        excluded_node_count=len(graph.nodes) - len(visible_nodes),
        excluded_edge_count=len(graph.edges) - len(visible_edges),
    )


@dataclass(frozen=True)
class SampleBuildStats:
    attempted: int
    built: int
    skipped_no_graph: int
    skipped_target_not_in_graph: int


class TemporalSampleBuilder:
    def __init__(self, graph_provider: GraphProvider) -> None:
        self._graph_provider = graph_provider

    def build(self, samples: list[NormalizedSample]) -> tuple[list[GraphSample], SampleBuildStats]:
        """One `GraphSample` per input sample that the provider could
        actually produce a graph for. A sample the provider has nothing for
        (`get_graph` returns `None`), or whose target domain isn't present
        in the graph *after* temporal filtering (the domain itself might
        only appear via a future-dated node, or the provider might have
        returned a graph for the wrong entity entirely) is skipped, not
        silently coerced into an empty-graph sample — both are counted in
        the returned `SampleBuildStats` so a caller can see exactly how much
        of the input dataset actually became trainable graph samples.
        """
        built: list[GraphSample] = []
        skipped_no_graph = 0
        skipped_target_not_in_graph = 0

        for sample in samples:
            raw_graph = self._graph_provider.get_graph(sample.target_domain, sample.reference_time)
            if raw_graph is None:
                skipped_no_graph += 1
                continue

            filtered = graph_at_time(raw_graph, sample.reference_time)
            target_node_id = domain_node_id(sample.target_domain)
            has_target = any(n.id == target_node_id and n.is_subject for n in filtered.graph.nodes)
            if not has_target:
                skipped_target_not_in_graph += 1
                continue

            built.append(
                GraphSample(
                    sample_id=sample.sample_id,
                    target_domain=sample.target_domain,
                    reference_time=sample.reference_time,
                    reference_time_confidence=sample.reference_time_confidence,
                    label=sample.label,
                    graph=filtered.graph,
                    source=sample.source,
                    source_id=sample.source_id,
                )
            )

        stats = SampleBuildStats(
            attempted=len(samples),
            built=len(built),
            skipped_no_graph=skipped_no_graph,
            skipped_target_not_in_graph=skipped_target_not_in_graph,
        )
        logger.info(
            "temporal_sample_builder attempted=%d built=%d skipped_no_graph=%d skipped_target_not_in_graph=%d",
            stats.attempted,
            stats.built,
            stats.skipped_no_graph,
            stats.skipped_target_not_in_graph,
        )
        return built, stats


def require_nonempty(samples: list[GraphSample], *, context: str) -> None:
    if not samples:
        raise DatasetError(DatasetErrorCode.NO_SAMPLES, f"{context}: no graph samples were produced")
