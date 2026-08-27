"""The wire contract for `InvestigationResult`.

Every field name here is camelCase because that's what the PhishScan
frontend's `InvestigationResult` TypeScript type expects — see
`src/types/investigation.ts` in the frontend repo, which this module is a
deliberate mirror of. Nothing above the `to_api_result` function at the
bottom should ever need to change to keep that mirror accurate; if the
frontend's contract changes, change it here first and let the type mismatch
guide the rest.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel

from domain.findings.models import Evidence, Finding
from domain.infrastructure.models import (
    CertificateInfo,
    DnsRecord,
    InfrastructureEdge,
    InfrastructureGraph,
    InfrastructureNode,
    RelatedDomain,
)
from domain.infrastructure.provenance import EvidenceProvenance
from domain.investigation.diagnostics import InvestigationDiagnostics, ProviderDiagnostic
from domain.investigation.models import Investigation, InvestigationResult, InvestigationSummary
from domain.investigation.signals import EvidenceSignal, StructuredReason


class _CamelModel(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True)


class InvestigationRequest(_CamelModel):
    """`POST /api/v1/investigations` request body."""

    url: str = Field(..., min_length=1, examples=["https://example.com/login"])


class EvidenceSchema(_CamelModel):
    id: str | None = None
    type: str
    label: str
    value: str
    # "dns" | "rdap" | "certificate_transparency" | "asn" | "target" |
    # "derived-from-observation" | "url_semantics" | "model" | None.
    source: str | None = None
    observed_at: datetime | None = None
    # Cross-reference to the real InfrastructureNode/Edge id this evidence is
    # actually about, when one exists — see domain/findings/models.py.
    entity_id: str | None = None
    relationship_id: str | None = None


class FindingSchema(_CamelModel):
    id: str
    severity: str
    title: str
    description: str
    evidence: list[EvidenceSchema]
    why_it_matters: str
    recommendation: str


class EvidenceProvenanceSchema(_CamelModel):
    """Where one node or edge came from, and whether it was really observed.

    Emitted on every node and edge, never optional. Its purpose is to remove
    the frontend's need to *infer* whether infrastructure is real: a
    fabricated node says `status: "simulated"`, `provider: "mock_dns"`, and
    cannot be mistaken for a resolved one.
    """

    # "target" | "dns" | "rdap" | "live_tls" | "certificate_transparency" |
    # "asn" | "derived".
    source: str
    # "observed" (a real provider saw this, and it describes now) |
    # "historical" (really observed, but by a log describing the past — a CT
    # entry) | "simulated" (fabricated by a mock provider) | "derived"
    # (computed from other evidence) | "unavailable".
    status: str
    # The provider identity that supplied it — "dns_resolver", "crt_sh",
    # "live_tls", "mock_dns". Null only where no provider was involved: the
    # submitted target itself, and derived facts.
    provider: str | None = None
    observed_at: datetime | None = None


class InfrastructureNodeSchema(_CamelModel):
    id: str
    type: str
    label: str
    meta: str | None = None
    is_subject: bool | None = None
    severity: str | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    provenance: EvidenceProvenanceSchema
    # The evidence *category* alone ("dns", "rdap", ...) — exactly
    # `provenance.source`, kept as a top-level field because grouping and
    # filtering by category is common enough that every caller would
    # otherwise reach through the object to reproduce it.
    evidence_source: str
    # Certificate-specific evidence, populated only for `type == "tls_certificate"`
    # nodes, straight from the metadata `graph/builder.py` already attaches —
    # never fabricated for a node that doesn't carry it. `label` is already
    # the certificate's issuer for these nodes, so it's not repeated here.
    certificate_id: str | None = None
    san_count: int | None = None
    # Populated only for a node built from a live TLS handshake: the exact
    # certificate identity, the endpoint that served it, and the protocol
    # negotiated. Absent on a certificate-transparency node, because none of
    # these are things a CT log observes.
    fingerprint_sha256: str | None = None
    peer_address: str | None = None
    negotiated_protocol: str | None = None


class InfrastructureEdgeSchema(_CamelModel):
    id: str
    source: str
    target: str
    relation: str
    label: str | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    provenance: EvidenceProvenanceSchema
    evidence_source: str


class InfrastructureGraphSchema(_CamelModel):
    nodes: list[InfrastructureNodeSchema]
    edges: list[InfrastructureEdgeSchema]


class CertificateInfoSchema(_CamelModel):
    issuer: str
    subject: str
    valid_from: datetime
    valid_to: datetime
    serial_number: str
    is_self_signed: bool
    days_until_expiry: int


class DnsRecordSchema(_CamelModel):
    type: str
    value: str
    ttl: int


class RelatedDomainSchema(_CamelModel):
    domain: str
    relation: str
    risk_category: str


class InvestigationSummarySchema(_CamelModel):
    registrar: str | None = None
    registered_on: datetime | None = None
    domain_age_days: int | None = None
    ip_address: str | None = None
    # These hosting fields describe the target's *primary* address — the one
    # `ip_address` names. `observed_asn_count` reports how many distinct
    # networks were observed across all resolved addresses, so a single ASN
    # here can never be read as the domain's only hosting network. Per-address
    # attribution is in the infrastructure graph's `announced_by` edges.
    asn: str | None = None
    asn_organization: str | None = None
    country: str | None = None
    hosting_provider: str | None = None
    observed_asn_count: int = 0


class EvidenceSignalSchema(_CamelModel):
    id: str
    category: str
    label: str
    description: str
    severity: str
    detail: str | None = None


class StructuredReasonSchema(_CamelModel):
    id: str
    label: str
    description: str
    severity: str
    weight: float


class ProviderDiagnosticSchema(_CamelModel):
    provider: str
    # "ok" (ran and returned data) | "empty" (ran, genuinely nothing to
    # report) | "failed" (`errorCode` says how) | "simulated" (no provider was
    # contacted). `success` alone could not separate the first two, so a
    # domain with no logged certificate and a broken certificate lookup
    # reported identically.
    status: str
    success: bool
    """Retained alongside `status` because it is what most callers want, and
    it is derived from it — never set independently. True for "empty": a
    lookup that completed and found nothing did not fail."""

    duration_ms: float
    error_code: str | None = None
    record_count: int | None = None


class InvestigationDiagnosticsSchema(_CamelModel):
    providers: list[ProviderDiagnosticSchema]
    graph_construction_duration_ms: float
    total_duration_ms: float
    graph_node_count: int
    graph_edge_count: int
    model_latency_status: str


class InvestigationResultSchema(_CamelModel):
    id: str
    url: str
    domain: str
    status: str
    classification: str
    risk_category: str
    risk_score: float
    model_confidence: float | None = None
    evidence_coverage: float
    semantic_score: float
    graph_signal: float
    # "evaluated" | "no_observed_infrastructure" — whether there was any
    # observed infrastructure for `graphSignal` to be a finding about. Without
    # it, `graphSignal: 0` is ambiguous: it is both "the graph was assessed and
    # nothing raised the score" and "every provider failed, so the graph holds
    # only the target and nothing was assessed". Not a confidence and not a
    # percentage — see `domain/investigation/enums.py`'s `GraphEvaluationState`.
    graph_evaluation_state: str
    graph_context_strength: str
    submitted_at: datetime
    completed_at: datetime | None = None
    summary: str
    infrastructure: InvestigationSummarySchema
    findings: list[FindingSchema]
    semantic_signals: list[EvidenceSignalSchema]
    infrastructure_signals: list[EvidenceSignalSchema]
    reasons: list[StructuredReasonSchema]
    infrastructure_graph: InfrastructureGraphSchema
    # The certificate observed on the target's own TLS endpoint. Absent when
    # the handshake did not happen or produced nothing — never filled in from
    # the CT entry below, which describes issuance history rather than what is
    # being served.
    certificate: CertificateInfoSchema | None = None
    certificate_transparency_certificate: CertificateInfoSchema | None = None
    dns_records: list[DnsRecordSchema]
    related_domains: list[RelatedDomainSchema]
    related_domains_total: int
    suspicious_neighbors_count: int
    # "experimental" | "production" — whether the *detector* behind this
    # assessment is a validated production model. See
    # `domain/investigation/enums.py`'s `ModelStatus`.
    #
    # Replaces `is_mock: Literal[True] = True`, which asserted on every
    # response that the investigation was mock. That was hardcoded, and after
    # the mock purge it was simply false: these are real providers querying
    # real infrastructure. It was also answering the wrong question — every
    # consumer rendered it as the experimental/production distinction above.
    model_status: str
    # "observed" | "simulated" | "unknown" — whether the infrastructure
    # evidence in this result was really observed. The authoritative answer to
    # that question, and the only one: nothing else in this schema describes
    # data provenance. See `domain/investigation/enums.py`'s
    # `EnrichmentProvenance`.
    enrichment_provenance: str
    diagnostics: InvestigationDiagnosticsSchema


class InvestigationListItemSchema(_CamelModel):
    """The compact shape `GET /investigations` (history) needs — never the full graph/findings payload.

    Named `...ListItem`, not `InvestigationSummary`, to avoid colliding with
    `InvestigationSummarySchema` above (the *infrastructure* summary —
    registrar/IP/ASN — embedded in a full result). Two different things
    that happen to both be "a summary of an investigation" in prose.
    """

    id: str
    target_url: str
    target_domain: str
    status: str
    verdict: str | None = None
    risk_score: float | None = None
    finding_count: int
    created_at: datetime


# -- domain -> wire mapping ---------------------------------------------------


def _evidence(evidence: Evidence) -> EvidenceSchema:
    return EvidenceSchema(
        id=evidence.id,
        type=evidence.type,
        label=evidence.label,
        value=evidence.value,
        source=evidence.source,
        observed_at=evidence.observed_at,
        entity_id=evidence.entity_id,
        relationship_id=evidence.relationship_id,
    )


def _finding(finding: Finding) -> FindingSchema:
    return FindingSchema(
        id=finding.id,
        severity=finding.severity.value,
        title=finding.title,
        description=finding.description,
        evidence=[_evidence(e) for e in finding.evidence],
        why_it_matters=finding.why_it_matters,
        recommendation=finding.recommendation,
    )


def _provenance(provenance: EvidenceProvenance) -> EvidenceProvenanceSchema:
    return EvidenceProvenanceSchema(
        source=provenance.source.value,
        status=provenance.status.value,
        provider=provenance.provider,
        observed_at=provenance.observed_at,
    )


def node_to_schema(node: InfrastructureNode) -> InfrastructureNodeSchema:
    san_names = node.metadata.get("san_names")
    return InfrastructureNodeSchema(
        id=node.id,
        type=node.type.value,
        label=node.label,
        meta=node.metadata.get("description"),
        is_subject=node.is_subject or None,
        severity=node.severity.value if node.severity else None,
        first_seen=node.first_seen,
        last_seen=node.last_seen,
        provenance=_provenance(node.provenance),
        evidence_source=node.evidence_source,
        certificate_id=node.metadata.get("certificate_id"),
        san_count=len(san_names) if isinstance(san_names, list) else None,
        fingerprint_sha256=node.metadata.get("fingerprint_sha256"),
        peer_address=node.metadata.get("peer_address"),
        negotiated_protocol=node.metadata.get("negotiated_protocol"),
    )


def edge_to_schema(edge: InfrastructureEdge) -> InfrastructureEdgeSchema:
    return InfrastructureEdgeSchema(
        id=edge.id,
        source=edge.source,
        target=edge.target,
        relation=edge.type.value,
        label=edge.metadata.get("label"),
        first_seen=edge.first_seen,
        last_seen=edge.last_seen,
        provenance=_provenance(edge.provenance),
        evidence_source=edge.evidence_source,
    )


def graph_to_schema(graph: InfrastructureGraph) -> InfrastructureGraphSchema:
    return InfrastructureGraphSchema(
        nodes=[node_to_schema(n) for n in graph.nodes],
        edges=[edge_to_schema(e) for e in graph.edges],
    )


def _certificate(certificate: CertificateInfo) -> CertificateInfoSchema:
    return CertificateInfoSchema(
        issuer=certificate.issuer,
        subject=certificate.subject,
        valid_from=certificate.valid_from,
        valid_to=certificate.valid_to,
        serial_number=certificate.serial_number,
        is_self_signed=certificate.is_self_signed,
        days_until_expiry=certificate.days_until_expiry,
    )


def _dns_record(record: DnsRecord) -> DnsRecordSchema:
    return DnsRecordSchema(type=record.type, value=record.value, ttl=record.ttl)


def _related_domain(related: RelatedDomain) -> RelatedDomainSchema:
    return RelatedDomainSchema(
        domain=related.domain,
        relation=related.relation.value,
        risk_category=related.risk_category.value,
    )


def _infrastructure_summary(summary: InvestigationSummary) -> InvestigationSummarySchema:
    return InvestigationSummarySchema(
        registrar=summary.registrar,
        registered_on=summary.registered_on,
        domain_age_days=summary.domain_age_days,
        ip_address=summary.ip_address,
        asn=summary.asn,
        asn_organization=summary.asn_organization,
        observed_asn_count=summary.observed_asn_count,
        country=summary.country,
        hosting_provider=summary.hosting_provider,
    )


def _evidence_signal(signal: EvidenceSignal) -> EvidenceSignalSchema:
    return EvidenceSignalSchema(
        id=signal.id,
        category=signal.category.value,
        label=signal.label,
        description=signal.description,
        severity=signal.severity.value,
        detail=signal.detail,
    )


def _reason(reason: StructuredReason) -> StructuredReasonSchema:
    return StructuredReasonSchema(
        id=reason.id,
        label=reason.label,
        description=reason.description,
        severity=reason.severity.value,
        weight=reason.weight,
    )


def _provider_diagnostic(diagnostic: ProviderDiagnostic) -> ProviderDiagnosticSchema:
    return ProviderDiagnosticSchema(
        status=diagnostic.status.value,
        record_count=diagnostic.record_count,
        provider=diagnostic.provider,
        success=diagnostic.success,
        duration_ms=diagnostic.duration_ms,
        error_code=diagnostic.error_code,
    )


def _diagnostics(diagnostics: InvestigationDiagnostics) -> InvestigationDiagnosticsSchema:
    return InvestigationDiagnosticsSchema(
        providers=[_provider_diagnostic(p) for p in diagnostics.providers],
        graph_construction_duration_ms=diagnostics.graph_construction_duration_ms,
        total_duration_ms=diagnostics.total_duration_ms,
        graph_node_count=diagnostics.graph_node_count,
        graph_edge_count=diagnostics.graph_edge_count,
        model_latency_status=diagnostics.model_latency_status,
    )


def to_api_result(result: InvestigationResult) -> InvestigationResultSchema:
    """The single place an internal `InvestigationResult` becomes the wire response."""
    return InvestigationResultSchema(
        id=result.id,
        url=result.url,
        domain=result.domain,
        status=result.status.value,
        classification=result.classification.value,
        risk_category=result.risk_category.value,
        risk_score=result.risk_score,
        model_confidence=result.model_confidence,
        evidence_coverage=result.evidence_coverage,
        semantic_score=result.semantic_score,
        graph_signal=result.graph_signal,
        graph_evaluation_state=result.graph_evaluation_state.value,
        graph_context_strength=result.graph_context_strength.value,
        submitted_at=result.submitted_at,
        completed_at=result.completed_at,
        summary=result.summary,
        infrastructure=_infrastructure_summary(result.infrastructure),
        findings=[_finding(f) for f in result.findings],
        semantic_signals=[_evidence_signal(s) for s in result.semantic_signals],
        infrastructure_signals=[_evidence_signal(s) for s in result.infrastructure_signals],
        reasons=[_reason(r) for r in result.reasons],
        infrastructure_graph=graph_to_schema(result.infrastructure_graph),
        certificate=_certificate(result.certificate) if result.certificate else None,
        certificate_transparency_certificate=(
            _certificate(result.certificate_transparency_certificate)
            if result.certificate_transparency_certificate
            else None
        ),
        dns_records=[_dns_record(r) for r in result.dns_records],
        related_domains=[_related_domain(r) for r in result.related_domains],
        related_domains_total=result.related_domains_total,
        suspicious_neighbors_count=result.suspicious_neighbors_count,
        model_status=result.model_status.value,
        enrichment_provenance=result.enrichment_provenance.value,
        diagnostics=_diagnostics(result.diagnostics),
    )


def to_api_list_item(investigation: Investigation) -> InvestigationListItemSchema:
    """The single place an internal `Investigation` tracking record becomes a history-list entry.

    Deliberately never touches `investigation.result.infrastructure_graph`
    or `.findings` (only their count) — see the class docstring on why the
    list endpoint must stay light.
    """
    result = investigation.result
    return InvestigationListItemSchema(
        id=investigation.id,
        target_url=investigation.target_url.canonical,
        target_domain=investigation.target_url.hostname,
        status=investigation.status.value,
        verdict=result.risk_category.value if result else None,
        risk_score=result.risk_score if result else None,
        finding_count=len(result.findings) if result else 0,
        created_at=investigation.created_at,
    )
