"""The wire contract for `InvestigationComparison`.

Same convention as `api/schemas/investigation.py`: camelCase via
`_CamelModel`, nothing above `to_api_comparison` restructures anything —
it's a pure rename. Reuses `InfrastructureNodeSchema`/`InfrastructureEdgeSchema`
directly (via `graph_to_schema`'s sibling helpers) so an added/removed node
or edge in a comparison response has exactly the same shape a client
already knows how to render from `infrastructureGraph`.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict
from pydantic.alias_generators import to_camel

from api.schemas.investigation import (
    InfrastructureEdgeSchema,
    InfrastructureNodeSchema,
    edge_to_schema,
    node_to_schema,
)
from domain.investigation.comparison import InvestigationComparison


class _CamelModel(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True)


class InvestigationComparisonSchema(_CamelModel):
    target_domain: str
    earlier_investigation_id: str
    earlier_submitted_at: datetime
    later_investigation_id: str
    later_submitted_at: datetime

    added_nodes: list[InfrastructureNodeSchema]
    removed_nodes: list[InfrastructureNodeSchema]
    unchanged_node_count: int

    added_edges: list[InfrastructureEdgeSchema]
    removed_edges: list[InfrastructureEdgeSchema]
    unchanged_edge_count: int


def to_api_comparison(comparison: InvestigationComparison) -> InvestigationComparisonSchema:
    return InvestigationComparisonSchema(
        target_domain=comparison.target_domain,
        earlier_investigation_id=comparison.earlier_investigation_id,
        earlier_submitted_at=comparison.earlier_submitted_at,
        later_investigation_id=comparison.later_investigation_id,
        later_submitted_at=comparison.later_submitted_at,
        added_nodes=[node_to_schema(n) for n in comparison.added_nodes],
        removed_nodes=[node_to_schema(n) for n in comparison.removed_nodes],
        unchanged_node_count=comparison.unchanged_node_count,
        added_edges=[edge_to_schema(e) for e in comparison.added_edges],
        removed_edges=[edge_to_schema(e) for e in comparison.removed_edges],
        unchanged_edge_count=comparison.unchanged_edge_count,
    )
