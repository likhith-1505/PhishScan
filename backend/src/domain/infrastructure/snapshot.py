"""A graph snapshot: one investigation's `InfrastructureGraph` plus the
context around it, packaged as a single self-contained object.

This is the shape a future GraphSAGE training/inference pipeline will
consume — not a database table, not a live query, just an immutable,
serializable snapshot of what one investigation's graph looked like at one
point in time. No graph database is introduced here; an in-memory domain
object is deliberately all this milestone builds (see `backend/README.md`).
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict

from domain.infrastructure.models import InfrastructureGraph
from domain.models.detection import GraphContext


class GraphSnapshot(BaseModel):
    model_config = ConfigDict(frozen=True)

    investigation_id: str
    target_node_id: str
    """The graph node ID of the investigation's own target domain — see
    `services.graph.builder.subject_node_id`. Always present as a node in `graph`."""
    created_at: datetime
    graph: InfrastructureGraph
    context: GraphContext


def build_graph_snapshot(
    *,
    investigation_id: str,
    target_node_id: str,
    graph: InfrastructureGraph,
    context: GraphContext,
    created_at: datetime,
) -> GraphSnapshot:
    return GraphSnapshot(
        investigation_id=investigation_id,
        target_node_id=target_node_id,
        created_at=created_at,
        graph=graph,
        context=context,
    )
