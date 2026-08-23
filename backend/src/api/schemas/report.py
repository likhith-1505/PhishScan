"""The wire contract for `SecurityReport`.

Same convention as `api/schemas/investigation.py`: camelCase via
`_CamelModel`, and everything below `to_api_report` is a pure rename, never
a restructuring. The frontend's `SecurityReport` TypeScript type (see
`src/types/investigation.ts` / `src/types/schemas.ts` in the frontend repo)
is a deliberate mirror of this module.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict
from pydantic.alias_generators import to_camel

from api.schemas.investigation import InfrastructureGraphSchema, graph_to_schema
from domain.report.models import SecurityReport


class _CamelModel(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True)


class ReportEvidenceSchema(_CamelModel):
    id: str | None = None
    type: str
    label: str
    value: str
    source: str | None = None
    observed_at: datetime | None = None
    entity_id: str | None = None
    relationship_id: str | None = None


class ReportFindingSchema(_CamelModel):
    id: str
    severity: str
    title: str
    description: str
    evidence: list[ReportEvidenceSchema]
    evidence_count: int
    why_it_matters: str
    recommendation: str


class ReportMetadataSchema(_CamelModel):
    report_id: str
    investigation_id: str
    generated_at: datetime
    target_url: str
    domain: str
    verdict: str
    classification: str
    risk_score: float | None = None
    report_version: str


class AssessmentSchema(_CamelModel):
    verdict: str
    classification: str
    risk_score: float
    model_confidence: float | None = None
    evidence_coverage: float
    model_status: str


class ExecutiveSummarySchema(_CamelModel):
    narrative: str
    findings_count: int
    related_domains_count: int
    evidence_coverage: float
    recommended_disposition: str


class GraphContextSummarySchema(_CamelModel):
    strength: str
    node_count: int
    edge_count: int
    target_degree: int
    neighbor_count: int
    related_domain_count: int


class InfrastructureAnalysisSchema(_CamelModel):
    graph: InfrastructureGraphSchema
    graph_context: GraphContextSummarySchema
    observations: list[str]


class TechnicalEvidenceRowSchema(_CamelModel):
    label: str
    value: str | None = None


class TechnicalEvidenceSectionSchema(_CamelModel):
    heading: str
    rows: list[TechnicalEvidenceRowSchema]


class EvidenceSourceEntrySchema(_CamelModel):
    source: str
    contribution: str


class SecurityReportSchema(_CamelModel):
    metadata: ReportMetadataSchema
    executive_summary: ExecutiveSummarySchema
    assessment: AssessmentSchema
    findings: list[ReportFindingSchema]
    infrastructure: InfrastructureAnalysisSchema
    technical_evidence: list[TechnicalEvidenceSectionSchema]
    evidence_sources: list[EvidenceSourceEntrySchema]
    recommendation: str
    disclaimers: list[str]


class ReportSummarySchema(_CamelModel):
    """The compact shape `GET /reports` (the Reports library) needs — no findings/graph payload."""

    report_id: str
    investigation_id: str
    generated_at: datetime
    target_url: str
    domain: str
    verdict: str
    risk_score: float | None = None
    findings_count: int
    report_version: str


# -- domain -> wire mapping ---------------------------------------------------


def to_api_report(report: SecurityReport) -> SecurityReportSchema:
    return SecurityReportSchema(
        metadata=ReportMetadataSchema(
            report_id=report.metadata.report_id,
            investigation_id=report.metadata.investigation_id,
            generated_at=report.metadata.generated_at,
            target_url=report.metadata.target_url,
            domain=report.metadata.domain,
            verdict=report.metadata.verdict.value,
            classification=report.metadata.classification.value,
            risk_score=report.metadata.risk_score,
            report_version=report.metadata.report_version,
        ),
        executive_summary=ExecutiveSummarySchema(
            narrative=report.executive_summary.narrative,
            findings_count=report.executive_summary.findings_count,
            related_domains_count=report.executive_summary.related_domains_count,
            evidence_coverage=report.executive_summary.evidence_coverage,
            recommended_disposition=report.executive_summary.recommended_disposition,
        ),
        assessment=AssessmentSchema(
            verdict=report.assessment.verdict.value,
            classification=report.assessment.classification.value,
            risk_score=report.assessment.risk_score,
            model_confidence=report.assessment.model_confidence,
            evidence_coverage=report.assessment.evidence_coverage,
            model_status=report.assessment.model_status.value,
        ),
        findings=[
            ReportFindingSchema(
                id=finding.id,
                severity=finding.severity.value,
                title=finding.title,
                description=finding.description,
                evidence=[
                    ReportEvidenceSchema(
                        id=e.id,
                        type=e.type,
                        label=e.label,
                        value=e.value,
                        source=e.source,
                        observed_at=e.observed_at,
                        entity_id=e.entity_id,
                        relationship_id=e.relationship_id,
                    )
                    for e in finding.evidence
                ],
                evidence_count=finding.evidence_count,
                why_it_matters=finding.why_it_matters,
                recommendation=finding.recommendation,
            )
            for finding in report.findings
        ],
        infrastructure=InfrastructureAnalysisSchema(
            graph=graph_to_schema(report.infrastructure.graph),
            graph_context=GraphContextSummarySchema(
                strength=report.infrastructure.graph_context.strength.value,
                node_count=report.infrastructure.graph_context.node_count,
                edge_count=report.infrastructure.graph_context.edge_count,
                target_degree=report.infrastructure.graph_context.target_degree,
                neighbor_count=report.infrastructure.graph_context.neighbor_count,
                related_domain_count=report.infrastructure.graph_context.related_domain_count,
            ),
            observations=report.infrastructure.observations,
        ),
        technical_evidence=[
            TechnicalEvidenceSectionSchema(
                heading=section.heading,
                rows=[
                    TechnicalEvidenceRowSchema(label=row.label, value=row.value)
                    for row in section.rows
                ],
            )
            for section in report.technical_evidence
        ],
        evidence_sources=[
            EvidenceSourceEntrySchema(source=entry.source, contribution=entry.contribution)
            for entry in report.evidence_sources
        ],
        recommendation=report.recommendation,
        disclaimers=report.disclaimers,
    )


def to_api_report_summary(report: SecurityReport) -> ReportSummarySchema:
    return ReportSummarySchema(
        report_id=report.metadata.report_id,
        investigation_id=report.metadata.investigation_id,
        generated_at=report.metadata.generated_at,
        target_url=report.metadata.target_url,
        domain=report.metadata.domain,
        verdict=report.metadata.verdict.value,
        risk_score=report.metadata.risk_score,
        findings_count=len(report.findings),
        report_version=report.metadata.report_version,
    )
