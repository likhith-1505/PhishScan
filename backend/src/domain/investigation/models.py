"""The investigation aggregate: the tracking record and its result.

`Investigation` is the job-tracking entity a repository persists.
`InvestigationResult` is the payload a completed investigation produces —
its shape is deliberately a 1:1 (snake_case) mirror of the frontend's
`InvestigationResult` TypeScript type, so the API layer's job is pure
renaming (see `api/schemas/investigation.py`), never restructuring.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from domain.findings.models import Finding
from domain.infrastructure.models import (
    CertificateInfo,
    DnsRecord,
    InfrastructureGraph,
    RelatedDomain,
)
from domain.investigation.diagnostics import InvestigationDiagnostics
from domain.investigation.enums import (
    Classification,
    EnrichmentProvenance,
    GraphContextStrength,
    GraphEvaluationState,
    InvestigationStatus,
    ModelStatus,
    ResultStatus,
    RiskCategory,
)
from domain.investigation.signals import EvidenceSignal, StructuredReason
from domain.investigation.url import NormalizedUrl


class InvestigationSummary(BaseModel):
    """Registration/hosting facts about the target — what `TechnicalAnalysis` renders.

    The hosting fields below (`ip_address`, `asn`, `asn_organization`,
    `country`, `hosting_provider`) all describe **one address**: the first
    address DNS returned. They are a coherent block about the target's primary
    address, not a summary of its hosting as a whole — a domain can resolve
    into several networks, and `observed_asn_count` says when it does.

    Anything reasoning about the domain's hosting in full reads the
    infrastructure graph, which carries an `ANNOUNCED_BY` edge per address.
    """

    model_config = ConfigDict(frozen=True)

    registrar: str | None = None
    registered_on: datetime | None = None
    domain_age_days: int | None = None
    ip_address: str | None = None
    asn: str | None = None
    asn_organization: str | None = None
    country: str | None = None
    hosting_provider: str | None = None
    observed_asn_count: int = 0
    """How many *distinct* networks were observed announcing this domain's
    addresses, across all of them.

    Exists so the fields above cannot be misread as the whole picture. Greater
    than one means `asn` is the primary address's network and not the only one,
    and no consumer may describe the domain as "hosted by" it alone. Zero means
    no address yielded an ASN — which is not the same as the domain having no
    hosting, only that none was observed."""


class InvestigationResult(BaseModel):
    """The complete, backend-agnostic result of investigating one URL."""

    model_config = ConfigDict(frozen=True)

    id: str
    url: str
    domain: str
    status: ResultStatus
    classification: Classification
    risk_category: RiskCategory
    risk_score: float = Field(ge=0, le=100)
    model_confidence: float | None = Field(default=None, ge=0, le=100)
    """`None` whenever no detector produced one, which is every investigation
    in this build: the semantic and graph detectors are deterministic rule
    sets, not models, and a rule set has no calibrated confidence. It used to
    be `60 + (hash(hostname) % 35)`."""
    evidence_coverage: float = Field(ge=0, le=100)
    semantic_score: float = Field(ge=0, le=100)
    graph_signal: float = Field(ge=0, le=100)
    graph_evaluation_state: GraphEvaluationState = GraphEvaluationState.EVALUATED
    """Whether there was any observed infrastructure for `graph_signal` to be
    a finding *about*.

    Without this, `graph_signal: 0.0` is ambiguous: it is the honest result
    for a domain whose DNS, RDAP, TLS and CT all answered and whose graph
    contained nothing suspicious, and it is equally what a domain gets when
    every provider failed and the graph holds only the submitted target. The
    first is an assessment; the second is the absence of one. Defaults to
    `EVALUATED` so records persisted before this field existed keep loading —
    those predate the distinction and cannot be re-derived after the fact."""

    graph_context_strength: GraphContextStrength
    submitted_at: datetime
    completed_at: datetime | None = None
    summary: str
    infrastructure: InvestigationSummary
    findings: list[Finding] = Field(default_factory=list)
    semantic_signals: list[EvidenceSignal] = Field(default_factory=list)
    infrastructure_signals: list[EvidenceSignal] = Field(default_factory=list)
    reasons: list[StructuredReason] = Field(default_factory=list)
    infrastructure_graph: InfrastructureGraph
    certificate: CertificateInfo | None = None
    """The certificate the target was observed *serving*, from a live TLS
    handshake. `None` means the handshake did not happen or yielded nothing —
    it is never backfilled from `certificate_transparency_certificate`, which
    would report a historical issuance as though it were what is being served
    now. See `providers/tls/live.py`."""

    certificate_transparency_certificate: CertificateInfo | None = None
    """The most recent certificate a public CT log recorded for this domain.
    Related to, and routinely different from, `certificate` above: a domain
    that has rotated CAs still has CT entries naming the previous issuer."""
    dns_records: list[DnsRecord] = Field(default_factory=list)
    related_domains: list[RelatedDomain] = Field(default_factory=list)
    related_domains_total: int = 0
    suspicious_neighbors_count: int = 0
    model_status: ModelStatus = ModelStatus.EXPERIMENTAL
    """Whether the *detector* that produced this assessment is a validated
    production model. Always `EXPERIMENTAL` today — see `ModelStatus`.

    Replaces an `is_mock: bool = True` that was hardcoded `True` on every
    completed investigation and on every API response, so a real investigation
    running real providers against real infrastructure reported itself as mock.
    Its only consumers were rendering it as this exact experimental/production
    distinction, which is what it now says."""

    enrichment_provenance: EnrichmentProvenance = EnrichmentProvenance.UNKNOWN
    """Whether the infrastructure evidence above was really observed — the
    authoritative answer to that question, read from the provider identity that
    actually returned each result. A statement about the *evidence*, entirely
    separate from `model_status` above, which is about the *detector*. Defaults
    to UNKNOWN so records persisted before this field existed load without
    claiming either."""
    diagnostics: InvestigationDiagnostics


class Investigation(BaseModel):
    """The job-tracking record a repository persists.

    Separate from `InvestigationResult` so an async pipeline can create a
    `QUEUED` investigation immediately and fill in `result` once analysis
    finishes, without changing the repository's shape.
    """

    model_config = ConfigDict(frozen=True)

    id: str
    target_url: NormalizedUrl
    created_at: datetime
    status: InvestigationStatus
    completed_at: datetime | None = None
    error_message: str | None = None
    result: InvestigationResult | None = None

    def with_result(self, result: InvestigationResult, *, completed_at: datetime) -> Investigation:
        """Return a copy of this investigation marked complete with `result` attached."""
        return self.model_copy(
            update={
                "status": InvestigationStatus.COMPLETED,
                "completed_at": completed_at,
                "result": result,
            }
        )

    def with_failure(self, error_message: str, *, completed_at: datetime) -> Investigation:
        """Return a copy of this investigation marked failed."""
        return self.model_copy(
            update={
                "status": InvestigationStatus.FAILED,
                "completed_at": completed_at,
                "error_message": error_message,
            }
        )
