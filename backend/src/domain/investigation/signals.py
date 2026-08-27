"""Supporting evidence models embedded directly in an `InvestigationResult`.

Distinct from `domain.findings.models.Finding`: these are the raw,
per-check signal feed (`EvidenceSignal`) and the ranked contributor list
(`StructuredReason`) that back a verdict, not the curated "Key Findings"
list a UI highlights.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from domain.investigation.enums import SignalCategory, SignalSeverity


class EvidenceSignal(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    category: SignalCategory
    label: str
    description: str
    severity: SignalSeverity
    detail: str | None = None


class StructuredReason(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    label: str
    description: str
    severity: SignalSeverity
    weight: float = Field(ge=0, le=1)
    """A fixed ordering weight derived from `severity` alone — **not** this
    reason's contribution to `risk_score`.

    Every reason of a given severity carries the identical value (see
    `_FINDING_SEVERITY_WEIGHT` in `services/investigation/orchestrator.py`),
    so this ranks reasons against each other and nothing more. It cannot be a
    score contribution: reasons are built from findings, findings are
    generated *after* fusion has already produced `risk_score`, and nothing
    downstream feeds them back into it. The risk score is
    `semantic.score * semantic_weight + graph.score * graph_weight` and has no
    per-finding term at all.

    The distinction is load-bearing rather than pedantic. Presented as a
    contribution it produced a claim the pipeline cannot support: a domain
    scoring 0.0 with the single finding "No Corroborating Findings" — whose
    entire meaning is that nothing was found — rendered a filled "15% of the
    overall risk score" meter."""
