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
