"""The `SecurityReport` domain model.

`InvestigationResult` (see `domain.investigation.models`) is the
investigation's own record — a `SecurityReport` is a separate, derived
artifact built *from* one by `services.report.builder.ReportBuilder`.
Keeping them distinct means `InvestigationResult` never grows
report-shaped fields (an executive summary, a recommendation sentence, a
disclaimer list) that only exist to be printed, and a report's shape can
evolve — a new section, a `report_version` bump — without touching the
investigation contract at all.

Every field here is meant to be populated by `ReportBuilder` from
structured investigation data only — no network calls, no LLM calls, no
model inference. See that module's docstring for the "why".
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from domain.findings.enums import Severity
from domain.findings.models import Evidence
from domain.infrastructure.models import InfrastructureGraph
from domain.investigation.enums import (
    Classification,
    GraphContextStrength,
    GraphEvaluationState,
    ModelStatus,
    RiskCategory,
)

# Re-exported: `ModelStatus` describes the detector that produced an
# assessment, so it belongs with the investigation vocabulary. Report code has
# always imported it from here, and continues to.
__all__ = ["ModelStatus"]

REPORT_VERSION = "PhishScan Report v1.0"


class ReportMetadata(BaseModel):
    """Identity and provenance of the report itself — not the investigation's own metadata."""

    model_config = ConfigDict(frozen=True)

    report_id: str
    investigation_id: str
    generated_at: datetime
    target_url: str
    domain: str
    verdict: RiskCategory
    classification: Classification
    risk_score: float | None = None
    report_version: str = REPORT_VERSION


class Assessment(BaseModel):
    """The model-derived read on the target — kept structurally separate from observed evidence."""

    model_config = ConfigDict(frozen=True)

    verdict: RiskCategory
    classification: Classification
    risk_score: float = Field(ge=0, le=100)
    model_confidence: float | None = Field(default=None, ge=0, le=100)
    evidence_coverage: float = Field(ge=0, le=100)
    model_status: ModelStatus


class ExecutiveSummary(BaseModel):
    """A deterministic, template-built narrative — never LLM-generated prose."""

    model_config = ConfigDict(frozen=True)

    narrative: str
    findings_count: int
    related_domains_count: int
    evidence_coverage: float
    recommended_disposition: str


class ReportFinding(BaseModel):
    """The report's own copy of a finding.

    Structurally identical to `domain.findings.models.Finding` today, but
    kept as a separate type: a report is a point-in-time snapshot, and
    tying it to `Finding`'s exact shape would mean any future evolution of
    the live findings model silently changes historical report content.
    """

    model_config = ConfigDict(frozen=True)

    id: str
    severity: Severity
    title: str
    description: str
    evidence: list[Evidence] = Field(default_factory=list)
    why_it_matters: str
    recommendation: str

    @property
    def evidence_count(self) -> int:
        return len(self.evidence)


class GraphContextSummary(BaseModel):
    """The numeric graph-context read — see `domain.investigation.enums.GraphContextStrength`'s
    doc comment: a statement about data availability, never about safety."""

    model_config = ConfigDict(frozen=True)

    evaluation_state: GraphEvaluationState = GraphEvaluationState.EVALUATED
    """Whether there was any observed infrastructure to assess. A report must
    not present "assessed, nothing found" and "nothing was there to assess" as
    the same result — see `GraphEvaluationState`."""

    strength: GraphContextStrength
    node_count: int
    edge_count: int
    target_degree: int
    neighbor_count: int
    related_domain_count: int


class InfrastructureAnalysis(BaseModel):
    """The graph itself (for rendering) plus its summary counts and short, factual observations."""

    model_config = ConfigDict(frozen=True)

    graph: InfrastructureGraph
    graph_context: GraphContextSummary
    observations: list[str] = Field(default_factory=list)


class TechnicalEvidenceRow(BaseModel):
    model_config = ConfigDict(frozen=True)

    label: str
    # `None` means the renderer must print "Not available" — never a
    # fabricated placeholder value.
    value: str | None = None


class TechnicalEvidenceSection(BaseModel):
    model_config = ConfigDict(frozen=True)

    heading: str
    rows: list[TechnicalEvidenceRow]


class EvidenceSourceEntry(BaseModel):
    model_config = ConfigDict(frozen=True)

    source: str
    contribution: str


class SecurityReport(BaseModel):
    """The complete, backend-built security assessment report for one investigation."""

    model_config = ConfigDict(frozen=True)

    metadata: ReportMetadata
    executive_summary: ExecutiveSummary
    assessment: Assessment
    findings: list[ReportFinding] = Field(default_factory=list)
    infrastructure: InfrastructureAnalysis
    technical_evidence: list[TechnicalEvidenceSection] = Field(default_factory=list)
    evidence_sources: list[EvidenceSourceEntry] = Field(default_factory=list)
    recommendation: str
    disclaimers: list[str] = Field(default_factory=list)
