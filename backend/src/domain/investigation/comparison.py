"""Deterministic infrastructure comparison between two investigations of the same target.

`compare_investigations` is a pure function over two already-fetched
`InvestigationResult`s — no repository access, no network calls. It
compares canonical node/edge identity (the same deterministic ids
`services/graph/builder.py` already produces), never presentation labels,
and never fuzzy-matches. See that module's docstring for why node/edge ids
are stable across investigations of the same infrastructure in the first
place — that stability is exactly what makes this comparison meaningful.

This module answers "what infrastructure changed", nothing more. It does
not, and must not, characterize a change as malicious — see
`backend/README.md`'s "Investigation comparison" section.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from domain.errors import TargetMismatchError
from domain.infrastructure.models import InfrastructureEdge, InfrastructureGraph, InfrastructureNode
from domain.investigation.models import InvestigationResult


class InvestigationComparison(BaseModel):
    """`earlier`/`later` are assigned by comparing `submitted_at`, not by which
    id the caller passed first — see `compare_investigations`."""

    model_config = ConfigDict(frozen=True)

    target_domain: str
    earlier_investigation_id: str
    earlier_submitted_at: datetime
    later_investigation_id: str
    later_submitted_at: datetime

    added_nodes: list[InfrastructureNode] = Field(default_factory=list)
    removed_nodes: list[InfrastructureNode] = Field(default_factory=list)
    unchanged_node_count: int = 0

    added_edges: list[InfrastructureEdge] = Field(default_factory=list)
    removed_edges: list[InfrastructureEdge] = Field(default_factory=list)
    unchanged_edge_count: int = 0


def _diff_nodes(
    earlier: InfrastructureGraph, later: InfrastructureGraph
) -> tuple[list[InfrastructureNode], list[InfrastructureNode], int]:
    earlier_by_id = {n.id: n for n in earlier.nodes}
    later_by_id = {n.id: n for n in later.nodes}
    added = [node for node_id, node in later_by_id.items() if node_id not in earlier_by_id]
    removed = [node for node_id, node in earlier_by_id.items() if node_id not in later_by_id]
    unchanged = len(set(earlier_by_id) & set(later_by_id))
    return added, removed, unchanged


def _diff_edges(
    earlier: InfrastructureGraph, later: InfrastructureGraph
) -> tuple[list[InfrastructureEdge], list[InfrastructureEdge], int]:
    earlier_by_id = {e.id: e for e in earlier.edges}
    later_by_id = {e.id: e for e in later.edges}
    added = [edge for edge_id, edge in later_by_id.items() if edge_id not in earlier_by_id]
    removed = [edge for edge_id, edge in earlier_by_id.items() if edge_id not in later_by_id]
    unchanged = len(set(earlier_by_id) & set(later_by_id))
    return added, removed, unchanged


def compare_investigations(
    a: InvestigationResult, b: InvestigationResult
) -> InvestigationComparison:
    """Compares two completed investigations' infrastructure graphs.

    Raises `TargetMismatchError` if `a.domain != b.domain` — comparison is
    only meaningful for two investigations of the same target; two
    unrelated domains are never silently diffed against each other. `a`/`b`
    order doesn't matter to the caller: this always reports the
    chronologically earlier one as `earlier` and the other as `later`,
    ordered by `submitted_at`.
    """
    if a.domain != b.domain:
        raise TargetMismatchError("Investigation comparison is only available for the same target.")

    # Ordered by `submitted_at`, with the investigation id as a stable
    # tie-breaker: two investigations of the same target *can* carry an
    # identical `submitted_at` (a `FixedClock` in tests; in principle two real
    # submissions landing in the same clock tick), and without the secondary
    # key `compare(a, b)` and `compare(b, a)` would disagree on which is
    # `earlier` — flipping the added/removed sets purely with argument order,
    # the one thing this function's contract promises never happens.
    earlier, later = (
        (a, b) if (a.submitted_at, a.id) <= (b.submitted_at, b.id) else (b, a)
    )

    added_nodes, removed_nodes, unchanged_node_count = _diff_nodes(
        earlier.infrastructure_graph, later.infrastructure_graph
    )
    added_edges, removed_edges, unchanged_edge_count = _diff_edges(
        earlier.infrastructure_graph, later.infrastructure_graph
    )

    return InvestigationComparison(
        target_domain=earlier.domain,
        earlier_investigation_id=earlier.id,
        earlier_submitted_at=earlier.submitted_at,
        later_investigation_id=later.id,
        later_submitted_at=later.submitted_at,
        added_nodes=added_nodes,
        removed_nodes=removed_nodes,
        unchanged_node_count=unchanged_node_count,
        added_edges=added_edges,
        removed_edges=removed_edges,
        unchanged_edge_count=unchanged_edge_count,
    )
