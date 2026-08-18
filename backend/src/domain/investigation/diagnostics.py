"""Real, measured timing/status data about how an investigation was produced.

Every field here is captured at the point of the actual call it describes
(see `services/enrichment/service.py`'s `_safe_call` and
`services/investigation/orchestrator.py`) — nothing is estimated or
fabricated. `model_latency_status` is a fixed `"not_deployed"` because no
real detection model is wired into this build yet (see
`backend/README.md`'s "What this build deliberately does not do") — not a
measurement, an honest statement that there is nothing to measure.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class ProviderDiagnostic(BaseModel):
    """One enrichment provider call's real outcome — see `EnrichmentService._safe_call`."""

    model_config = ConfigDict(frozen=True)

    provider: str
    success: bool
    duration_ms: float
    error_code: str | None = None


class InvestigationDiagnostics(BaseModel):
    model_config = ConfigDict(frozen=True)

    providers: list[ProviderDiagnostic] = Field(default_factory=list)
    graph_construction_duration_ms: float
    total_duration_ms: float
    graph_node_count: int
    graph_edge_count: int
    model_latency_status: Literal["not_deployed"] = "not_deployed"
