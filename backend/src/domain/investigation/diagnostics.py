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

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class ProviderStatus(StrEnum):
    """What actually happened on one provider call.

    A plain `success: bool` cannot express the distinction that matters most
    when reading an investigation: a provider that ran and found nothing is
    not the same as a provider that ran and returned data, and neither is the
    same as one that never really ran at all. Collapsing those made "no
    certificate" and "certificate lookup broken" look identical downstream.
    """

    OK = "ok"
    """Ran against the real service and returned usable data."""

    EMPTY = "empty"
    """Ran against the real service, which genuinely had nothing to report.
    A real answer, not a failure — plenty of domains have no MX record and no
    logged certificate."""

    FAILED = "failed"
    """Ran and failed. `error_code` says how: timeout, HTTP error, unparseable
    response, transport failure."""

    SIMULATED = "simulated"
    """No provider was contacted. A simulator produced this, so the timing
    below describes a function call rather than a round-trip."""


class ProviderDiagnostic(BaseModel):
    """One enrichment provider call's real outcome — see `EnrichmentService._safe_call`."""

    model_config = ConfigDict(frozen=True)

    provider: str
    status: ProviderStatus
    duration_ms: float
    error_code: str | None = None
    record_count: int | None = None
    """How many records the provider returned, where that is a meaningful
    question (certificates from a CT log, DNS records). `None` where it is
    not, or where the call failed before there was anything to count."""

    @property
    def success(self) -> bool:
        """Whether the call completed without error.

        Deliberately true for `EMPTY`: "the CT log has no certificate for this
        domain" is a successful lookup with a negative answer, and treating it
        as a failure would misreport a normal state as an outage. Use `status`
        when the difference matters.
        """
        return self.status is not ProviderStatus.FAILED


class InvestigationDiagnostics(BaseModel):
    model_config = ConfigDict(frozen=True)

    providers: list[ProviderDiagnostic] = Field(default_factory=list)
    graph_construction_duration_ms: float
    total_duration_ms: float
    graph_node_count: int
    graph_edge_count: int
    model_latency_status: Literal["not_deployed"] = "not_deployed"
