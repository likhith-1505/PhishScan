"""`InvestigationService` — the pipeline orchestrator.

Runs, in order: normalize -> enrich -> build graph -> semantic analysis ->
graph analysis -> fusion -> finding generation -> assemble result ->
persist. It knows the *shape* of that pipeline and nothing about how any
one stage is implemented — every dependency below is an interface, wired
together in `app/dependencies.py`.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time

from domain.errors import InvestigationFailedError, InvestigationNotFoundError
from domain.findings.enums import Severity
from domain.findings.models import Finding
from domain.infrastructure.enums import EdgeType
from domain.infrastructure.models import InfrastructureGraph, RelatedDomain
from domain.infrastructure.snapshot import build_graph_snapshot
from domain.investigation.assessment import (
    INSUFFICIENT_EVIDENCE_SUMMARY,
    apply_evidence_floor,
)
from domain.investigation.diagnostics import (
    InvestigationDiagnostics,
    ProviderDiagnostic,
    ProviderStatus,
)
from domain.investigation.enums import (
    InvestigationStatus,
    ModelStatus,
    ResultStatus,
    RiskCategory,
    SignalCategory,
    SignalSeverity,
    risk_category_from_score,
)
from domain.investigation.mapping import (
    risk_category_for_signal_severity,
    signal_severity_for_risk_category,
)
from domain.investigation.models import Investigation, InvestigationResult, InvestigationSummary
from domain.investigation.signals import EvidenceSignal, StructuredReason
from domain.investigation.url import NormalizedUrl
from domain.models.detection import SemanticSignal
from providers.ct.interface import CertificateTransparencyStatus
from providers.source import is_simulated_provider
from repositories.investigation_repository import InvestigationRepository
from services.detection.fusion import FusionDetector
from services.detection.graph import GraphDetector
from services.detection.semantic import SemanticDetector
from services.enrichment.asn_coverage import AsnObservationStatus
from services.enrichment.models import EnrichmentResult
from services.enrichment.service import EnrichmentService
from services.findings.engine import FindingEngine
from services.graph.builder import GraphBuilder, subject_node_id
from services.graph.context import GraphContextCalculator
from services.investigation.url_normalization import normalize_url
from utils.clock import Clock, SystemClock
from utils.ids import new_investigation_id, new_signal_id

logger = logging.getLogger("phishscan.investigation")

_CT_ATTEMPT_STATUS: dict[CertificateTransparencyStatus, ProviderStatus] = {
    CertificateTransparencyStatus.AVAILABLE: ProviderStatus.OK,
    CertificateTransparencyStatus.NO_DATA: ProviderStatus.EMPTY,
    CertificateTransparencyStatus.UNAVAILABLE: ProviderStatus.FAILED,
}


def _certificate_transparency_attempts(enrichment: EnrichmentResult) -> list[ProviderDiagnostic]:
    """One diagnostic row per CT service actually tried.

    Certificate transparency is the only enrichment source with more than one
    implementation behind it (see `providers/ct/failover.py`), so the single
    `certificate_transparency` row `EnrichmentService` records cannot explain
    *which* service answered, or — when the stage produced a result but no
    certificate — which ones were tried. These rows sit alongside it rather
    than replacing it.

    Known limitation: when *every* CT service fails, the failover raises and
    `EnrichmentService._safe_call` collapses that to `certificate_transparency
    = None` with a single `failed` / `ct_unavailable` diagnostic row. The
    per-service `CertificateTransparencyAttempt` records the failover built are
    not recoverable here, so the individual failure modes (one timed out, one
    was rate-limited) survive only in the application logs — see
    `FailoverCertificateTransparencyProvider._attempt`. The stage-level
    outcome is still correct and distinct: `ct_unavailable`, never `no_data`.
    """
    ct = enrichment.certificate_transparency
    if ct is None:
        return []
    return [
        ProviderDiagnostic(
            provider=f"certificate_transparency:{attempt.provider}",
            status=_CT_ATTEMPT_STATUS[attempt.status],
            duration_ms=attempt.duration_ms,
            record_count=attempt.record_count,
            error_code=attempt.error_code,
        )
        for attempt in ct.attempts
    ]

_ASN_OBSERVATION_STATUS: dict[AsnObservationStatus, ProviderStatus] = {
    AsnObservationStatus.OK: ProviderStatus.OK,
    AsnObservationStatus.NO_DATA: ProviderStatus.EMPTY,
    AsnObservationStatus.NOT_APPLICABLE: ProviderStatus.EMPTY,
    AsnObservationStatus.TIMEOUT: ProviderStatus.FAILED,
    AsnObservationStatus.PROVIDER_ERROR: ProviderStatus.FAILED,
}


def _asn_observations(enrichment: EnrichmentResult) -> list[ProviderDiagnostic]:
    """One diagnostic row per address an ASN lookup was attempted for.

    ASN enrichment is now per-address — every resolved IP gets its own lookup —
    so the single `asn` row `EnrichmentService` records cannot say which
    addresses were attributed and which were not. These rows sit alongside it,
    exactly as the CT per-service rows do above, and they are what makes a
    partially-covered domain legible: one address timing out is visible as that
    address timing out rather than as the ASN stage failing.
    """
    observations = enrichment.asn_coverage.observations
    if len(observations) <= 1:
        # Nothing the single `asn` row does not already say.
        return []
    rows: list[ProviderDiagnostic] = []
    for observation in observations:
        status = _ASN_OBSERVATION_STATUS[observation.status]
        # Read from the identity of the provider that actually answered, the
        # same rule `EnrichmentService._safe_call` and `EnrichmentResult
        # .provenance` use. A rollup or a derived row must never upgrade
        # simulated work to a real lookup.
        source = observation.result.source if observation.result is not None else None
        if source is not None and is_simulated_provider(source.provider):
            status = ProviderStatus.SIMULATED
        rows.append(
            ProviderDiagnostic(
                provider=f"asn:{observation.ip_address}",
                status=status,
                duration_ms=observation.duration_ms,
                record_count=1 if observation.result is not None else 0,
                error_code=observation.error_code,
            )
        )
    return rows


_FINDING_SEVERITY_TO_SIGNAL_SEVERITY: dict[Severity, SignalSeverity] = {
    Severity.LOW: SignalSeverity.LOW,
    Severity.MEDIUM: SignalSeverity.SUSPICIOUS,
    Severity.HIGH: SignalSeverity.HIGH_RISK,
    Severity.CRITICAL: SignalSeverity.CRITICAL,
}
# Ordering weight for `StructuredReason`, keyed on severity alone — see that
# model's `weight` docstring. Deliberately *not* a score contribution: every
# reason of a severity gets the same number, and findings are generated after
# fusion has already produced `risk_score`, so none of these can have
# contributed to it.
_FINDING_SEVERITY_WEIGHT: dict[Severity, float] = {
    Severity.CRITICAL: 0.4,
    Severity.HIGH: 0.25,
    Severity.MEDIUM: 0.2,
    Severity.LOW: 0.15,
}


class InvestigationService:
    def __init__(
        self,
        enrichment_service: EnrichmentService,
        graph_builder: GraphBuilder,
        graph_context_calculator: GraphContextCalculator,
        semantic_detector: SemanticDetector,
        graph_detector: GraphDetector,
        fusion_detector: FusionDetector,
        finding_engine: FindingEngine,
        repository: InvestigationRepository,
        clock: Clock | None = None,
    ) -> None:
        self._enrichment = enrichment_service
        self._graph_builder = graph_builder
        self._graph_context_calculator = graph_context_calculator
        self._semantic_detector = semantic_detector
        self._graph_detector = graph_detector
        self._fusion_detector = fusion_detector
        self._finding_engine = finding_engine
        self._repository = repository
        self._clock = clock or SystemClock()

    async def investigate(self, raw_url: str) -> InvestigationResult:
        """Run the full pipeline for `raw_url` and return the completed result.

        Raises `InvalidUrlError` (from `normalize_url`) before any tracking
        record is created, and `InvestigationFailedError` if a later stage
        fails — the partially-run investigation is still persisted as
        `FAILED` in that case, for later inspection.
        """
        normalized = normalize_url(raw_url)
        started_at = time.monotonic()
        submitted_at = self._clock.now()
        investigation_id = new_investigation_id()

        tracking = Investigation(
            id=investigation_id,
            target_url=normalized,
            created_at=submitted_at,
            status=InvestigationStatus.RUNNING,
        )
        await self._repository.create(tracking)

        # Tracks the in-flight "record this as completed" write, so a
        # cancellation landing during it (see the `except CancelledError`
        # clause below) can wait for *that* write rather than starting a
        # second, competing one. `None` until the pipeline actually has a
        # result to persist.
        result_write: asyncio.Task[Investigation] | None = None

        try:
            enrichment = await self._enrichment.enrich(normalized.hostname, investigation_id=investigation_id)
            graph_started = time.monotonic()
            graph = self._graph_builder.build(normalized.hostname, enrichment)
            graph_construction_duration_ms = round((time.monotonic() - graph_started) * 1000, 1)
            context = self._graph_context_calculator.calculate(graph, subject_node_id(normalized.hostname))

            semantic_signal = await self._semantic_detector.predict(normalized)
            graph_signal = await self._graph_detector.predict(normalized.hostname, graph, context)
            fusion = await self._fusion_detector.predict(semantic_signal, graph_signal, context)

            evidence_coverage = self._evidence_coverage(enrichment)
            # Applied here rather than inside the fusion detector: whether an
            # investigation collected enough to be assessed is a property of
            # the run, not of the model, and it must hold for whatever model
            # is wired in later. See `domain/investigation/assessment.py`.
            classification, risk_category = apply_evidence_floor(
                fusion.classification,
                risk_category_from_score(fusion.risk_score),
                evidence_coverage,
            )
            graph = self._graph_builder.apply_subject_severity(
                graph, signal_severity_for_risk_category(risk_category)
            )

            snapshot = build_graph_snapshot(
                investigation_id=investigation_id,
                target_node_id=subject_node_id(normalized.hostname),
                graph=graph,
                context=context,
                created_at=self._clock.now(),
            )
            logger.debug(
                "graph snapshot built",
                extra={
                    "investigation_id": investigation_id,
                    "node_count": len(snapshot.graph.nodes),
                    "edge_count": len(snapshot.graph.edges),
                    "graph_context_strength": context.graph_context_strength,
                },
            )

            findings = self._finding_engine.generate(normalized, enrichment, graph, semantic_signal)
            reasons = self._reasons_from_findings(findings)
            semantic_signals = self._semantic_evidence_signals(normalized, semantic_signal)
            infrastructure_signals = self._infrastructure_evidence_signals(enrichment)
            related_domains = self._related_domains_from_graph(graph)
            infrastructure_summary = self._infrastructure_summary(enrichment)
            # Kept strictly separate. `certificate` is what the target is
            # actually serving; the CT entry is what a log recorded at some
            # point. Collapsing them is precisely the defect that made an
            # investigation report a Let's Encrypt issuer for a domain serving
            # a Google Trust Services certificate.
            certificate = enrichment.live_tls.certificate if enrichment.live_tls else None
            ct_certificate = (
                enrichment.certificate_transparency.certificate if enrichment.certificate_transparency else None
            )

            completed_at = self._clock.now()
            total_duration_ms = round((time.monotonic() - started_at) * 1000, 1)
            diagnostics = InvestigationDiagnostics(
                providers=[
                    *enrichment.diagnostics,
                    *_certificate_transparency_attempts(enrichment),
                    *_asn_observations(enrichment),
                ],
                graph_construction_duration_ms=graph_construction_duration_ms,
                total_duration_ms=total_duration_ms,
                graph_node_count=len(graph.nodes),
                graph_edge_count=len(graph.edges),
            )
            result = InvestigationResult(
                id=investigation_id,
                url=normalized.original,
                domain=normalized.hostname,
                status=ResultStatus.COMPLETED,
                classification=classification,
                risk_category=risk_category,
                # Rounded here, and only here: `classification` above and
                # `risk_category` (via `risk_category_from_score` a few lines
                # up) were both already decided against `fusion.risk_score`
                # at full precision. This is the one presentation-rounding
                # step for the score, applied after every threshold decision
                # that depends on it has already run — see the "PRECISION"
                # note in `services/detection/fusion.py`.
                risk_score=round(fusion.risk_score, 2),
                model_confidence=fusion.confidence,
                evidence_coverage=evidence_coverage,
                semantic_score=semantic_signal.score,
                graph_signal=graph_signal.score,
                graph_evaluation_state=graph_signal.evaluation_state,
                graph_context_strength=context.strength,
                submitted_at=submitted_at,
                completed_at=completed_at,
                summary=self._summary_text(normalized.hostname, risk_category),
                infrastructure=infrastructure_summary,
                findings=findings,
                semantic_signals=semantic_signals,
                infrastructure_signals=infrastructure_signals,
                reasons=reasons,
                infrastructure_graph=graph,
                certificate=certificate,
                certificate_transparency_certificate=ct_certificate,
                dns_records=enrichment.dns.records if enrichment.dns else [],
                related_domains=related_domains,
                related_domains_total=len(related_domains),
                suspicious_neighbors_count=sum(1 for d in related_domains if d.risk_category != RiskCategory.LOW),
                # A property of the detectors, not of this investigation:
                # no validated fused detector is deployed in this build. The
                # question of whether the *evidence* is real is answered
                # separately and authoritatively, on the next line.
                model_status=ModelStatus.EXPERIMENTAL,
                enrichment_provenance=enrichment.provenance,
                diagnostics=diagnostics,
            )

            # Shielded, and tracked via `result_write` rather than a plain
            # `await`: `SqliteInvestigationRepository.update` performs its
            # write on a worker thread (`asyncio.to_thread`), and cancelling
            # the coroutine that is awaiting a `to_thread` call does not stop
            # the underlying thread — the write keeps running regardless. A
            # bare `await` here would let a cancellation landing mid-write
            # fall into the `except CancelledError` clause below, which would
            # then start a *second*, independent write recording the
            # investigation as failed — racing this one for whichever
            # commits last. That race is real, not hypothetical: it silently
            # decides whether a caller reading this investigation back later
            # sees the real, complete result or "interrupted, no result",
            # and under write contention (this store's `busy_timeout` is 10s)
            # the window is wide enough to matter. The `except` clause below
            # awaits this same task instead of starting a competing write, so
            # the two can never race — see `asyncio.shield`'s documented
            # cancellation idiom.
            result_write = asyncio.ensure_future(
                self._repository.update(tracking.with_result(result, completed_at=completed_at))
            )
            await asyncio.shield(result_write)
            logger.info(
                "investigation completed",
                extra={
                    "investigation_id": investigation_id,
                    "hostname": normalized.hostname,
                    "status": "completed",
                    "duration_ms": round((time.monotonic() - started_at) * 1000, 1),
                },
            )
            return result
        except asyncio.CancelledError:
            # The investigation was cancelled mid-flight (a server shutdown,
            # a request timeout, a caller abandoning the await). The pipeline
            # is a single synchronous pass with no resume path, so the
            # tracking record created above would otherwise sit in `RUNNING`
            # forever — indistinguishable in history from one that is still
            # in progress.
            if result_write is not None:
                # The completed-result write was already under way (see
                # above) — wait for that specific write to actually land
                # instead of starting a second, competing one. This is the
                # documented `asyncio.shield` pattern: the shield kept
                # `result_write` running when this task was cancelled, so
                # awaiting it again here does not repeat any work — it just
                # blocks until the write already in flight finishes.
                with contextlib.suppress(Exception):
                    await result_write
            else:
                # No result was ever produced, so there is nothing a second
                # write could race against — record it as failed on a
                # best-effort, shielded write (so a second cancellation still
                # lets the write land), then let the cancellation propagate.
                with contextlib.suppress(Exception):
                    await asyncio.shield(
                        self._repository.update(
                            tracking.with_failure(
                                "The investigation was interrupted before it completed.",
                                completed_at=self._clock.now(),
                            )
                        )
                    )
            logger.warning(
                "investigation cancelled",
                extra={
                    "investigation_id": investigation_id,
                    "hostname": normalized.hostname,
                    "status": "cancelled",
                    "duration_ms": round((time.monotonic() - started_at) * 1000, 1),
                },
            )
            raise
        except Exception as exc:
            failed_at = self._clock.now()
            await self._repository.update(tracking.with_failure(str(exc), completed_at=failed_at))
            logger.warning(
                "investigation failed",
                extra={
                    "investigation_id": investigation_id,
                    "hostname": normalized.hostname,
                    "status": "failed",
                    "duration_ms": round((time.monotonic() - started_at) * 1000, 1),
                },
                exc_info=True,
            )
            # Deliberately generic: this message reaches the API response
            # verbatim (see api/errors.py's InvestigationFailedError
            # handler), so it must never echo `str(exc)` — that could leak
            # an internal exception message, file path, or provider detail
            # to the caller. The full exception is already logged above.
            raise InvestigationFailedError(
                "The investigation could not be completed due to an internal error."
            ) from exc

    async def get(self, investigation_id: str) -> InvestigationResult:
        tracking = await self._repository.get(investigation_id)
        if tracking is None or tracking.result is None:
            raise InvestigationNotFoundError(f"No investigation found with id '{investigation_id}'.")
        return tracking.result

    async def list_investigations(self) -> list[Investigation]:
        """Every tracked investigation (queued/running/completed/failed), most recent first.

        Returns the tracking record, not just completed results — a history
        view legitimately wants to show a `FAILED` entry too, not silently
        drop it. Callers that only care about completed investigations
        filter on `.status`/`.result` themselves; see
        `api/schemas/investigation.py`'s list-item mapping.
        """
        return await self._repository.list()

    # -- assembly helpers -------------------------------------------------

    def _reasons_from_findings(self, findings: list[Finding]) -> list[StructuredReason]:
        return [
            StructuredReason(
                id=new_signal_id("reason"),
                label=finding.title,
                description=finding.description,
                severity=_FINDING_SEVERITY_TO_SIGNAL_SEVERITY[finding.severity],
                weight=_FINDING_SEVERITY_WEIGHT[finding.severity],
            )
            for finding in findings
        ]

    def _semantic_evidence_signals(
        self, url: NormalizedUrl, semantic: SemanticSignal
    ) -> list[EvidenceSignal]:
        hostname = url.hostname
        signals: list[EvidenceSignal] = []
        for feature in semantic.features:
            if feature.name == "brand_lookalike":
                signals.append(
                    EvidenceSignal(
                        id=new_signal_id("sig"),
                        category=SignalCategory.URL_SEMANTICS,
                        label="Brand impersonation pattern",
                        description="The domain references a well-known brand name it does not belong to.",
                        severity=SignalSeverity.HIGH_RISK,
                        detail=hostname,
                    )
                )
            elif feature.name == "suspicious_keyword":
                signals.append(
                    EvidenceSignal(
                        id=new_signal_id("sig"),
                        category=SignalCategory.URL_SEMANTICS,
                        label="Credential-harvesting keyword",
                        # "Hostname", not "Path or hostname": the semantic
                        # detector reads `NormalizedUrl.hostname` and nothing
                        # else — no path, query, fragment, port or scheme
                        # reaches `assess_hostname`. Naming the path as a
                        # possible source described evidence that was never
                        # examined. `detail` names the token that actually
                        # matched, so the signal says which condition fired
                        # rather than only that one did.
                        description="The hostname contains a keyword commonly used in phishing lures.",
                        severity=SignalSeverity.SUSPICIOUS,
                        detail=feature.value,
                    )
                )
            elif feature.name == "low_cost_tld":
                signals.append(
                    EvidenceSignal(
                        id=new_signal_id("sig"),
                        category=SignalCategory.URL_SEMANTICS,
                        label="Low-cost top-level domain",
                        description="Registered under a TLD frequently used for disposable phishing domains.",
                        severity=SignalSeverity.SUSPICIOUS,
                    )
                )
            elif feature.name == "subdomain_depth":
                signals.append(
                    EvidenceSignal(
                        id=new_signal_id("sig"),
                        category=SignalCategory.URL_SEMANTICS,
                        label="Subdomain depth",
                        # A count, with no verdict attached. It previously
                        # closed with "consistent with typical usage", which
                        # this rule has no basis to assert — the depth is
                        # never scored, and the sentence read as reassurance
                        # at any depth, including one that is not typical at
                        # all. It also reported `count(".")`, so it called
                        # `example.com` one level deep when it has none.
                        description=(
                            f"Hostname has {feature.value} subdomain level(s) in front of its "
                            "registrable domain. Reported for context; it does not contribute to the score."
                        ),
                        severity=SignalSeverity.INFO,
                    )
                )
        return signals

    def _infrastructure_evidence_signals(self, enrichment: EnrichmentResult) -> list[EvidenceSignal]:
        signals: list[EvidenceSignal] = []

        if enrichment.rdap and enrichment.rdap.domain_age_days is not None:
            age = enrichment.rdap.domain_age_days
            if enrichment.rdap.is_recently_registered:
                signals.append(
                    EvidenceSignal(
                        id=new_signal_id("sig"),
                        category=SignalCategory.INFRASTRUCTURE,
                        label="Newly registered domain",
                        description=f"Domain was registered {age} day(s) ago, well inside the high-risk window.",
                        severity=SignalSeverity.HIGH_RISK,
                    )
                )
            else:
                signals.append(
                    EvidenceSignal(
                        id=new_signal_id("sig"),
                        category=SignalCategory.INFRASTRUCTURE,
                        label="Domain age",
                        description=f"Domain has been registered for {age} day(s).",
                        severity=SignalSeverity.INFO,
                    )
                )

        # Deliberately the *live* certificate, not the CT one: CT logs only
        # ever contain CA-issued certificates (see providers/ct/crt_sh.py), so
        # a self-signed check against CT evidence can never be true in real
        # mode — it was unreachable code pretending to be a detector.
        certificate = enrichment.live_tls.certificate if enrichment.live_tls else None
        if certificate:
            if certificate.is_self_signed:
                signals.append(
                    EvidenceSignal(
                        id=new_signal_id("sig"),
                        category=SignalCategory.CERTIFICATE,
                        label="Self-signed certificate",
                        description="TLS certificate is self-signed rather than issued by a public certificate authority.",
                        severity=SignalSeverity.HIGH_RISK,
                    )
                )
            else:
                signals.append(
                    EvidenceSignal(
                        id=new_signal_id("sig"),
                        category=SignalCategory.CERTIFICATE,
                        label="Certificate authority",
                        description="TLS certificate was issued by a recognized public certificate authority.",
                        severity=SignalSeverity.INFO,
                    )
                )

        if enrichment.asn:
            # `organization` is now nullable, because the provider genuinely
            # may not report an AS name. It used to fall back to the string
            # "AS13335", which reached this sentence as though it were the
            # operator's name — "Hosting network (AS13335) has no significant
            # history of abuse reports." Naming the ASN when there is no name
            # is accurate; presenting the ASN *as* a name was not.
            organization = enrichment.asn.organization
            network_label = organization or enrichment.asn.asn
            haystack = (organization or "").lower()
            is_bulk_host = "bulk" in haystack or "anonymiz" in haystack
            # When the domain's addresses span several networks this sentence
            # is about one of them, and says so. Naming a single network
            # unqualified would assert that it hosts the domain, which the
            # evidence does not support once a second network is observed.
            others = len(enrichment.asn_coverage.distinct_asns) - 1
            scope = f" (1 of {others + 1} networks observed)" if others > 0 else ""
            signals.append(
                EvidenceSignal(
                    id=new_signal_id("sig"),
                    category=SignalCategory.INFRASTRUCTURE,
                    label="Hosting reputation",
                    description=(
                        f"Hosting network ({network_label}){scope} is disproportionately used for "
                        "disposable infrastructure."
                        if is_bulk_host
                        else f"Hosting network ({network_label}){scope} has no significant history "
                        "of abuse reports."
                    ),
                    severity=SignalSeverity.SUSPICIOUS if is_bulk_host else SignalSeverity.INFO,
                )
            )

        return signals

    def _related_domains_from_graph(self, graph: InfrastructureGraph) -> list[RelatedDomain]:
        sibling_ids = {edge.target for edge in graph.edges if edge.type == EdgeType.STRUCTURALLY_IDENTICAL_TO}
        related: list[RelatedDomain] = []
        for node in graph.nodes:
            if node.id in sibling_ids:
                severity = node.severity or SignalSeverity.LOW
                related.append(
                    RelatedDomain(
                        domain=node.label,
                        relation=EdgeType.STRUCTURALLY_IDENTICAL_TO,
                        risk_category=risk_category_for_signal_severity(severity),
                    )
                )
        return related

    def _infrastructure_summary(self, enrichment: EnrichmentResult) -> InvestigationSummary:
        return InvestigationSummary(
            registrar=enrichment.rdap.registrar if enrichment.rdap else None,
            registered_on=enrichment.rdap.registered_on if enrichment.rdap else None,
            domain_age_days=enrichment.rdap.domain_age_days if enrichment.rdap else None,
            ip_address=enrichment.dns.ip_addresses[0] if enrichment.dns and enrichment.dns.ip_addresses else None,
            # `enrichment.asn` is explicitly the primary address's observation
            # — the same address `ip_address` above names, so this block stays
            # internally consistent. See `EnrichmentResult.asn`.
            asn=enrichment.asn.asn if enrichment.asn else None,
            asn_organization=enrichment.asn.organization if enrichment.asn else None,
            country=enrichment.asn.country if enrichment.asn else None,
            hosting_provider=enrichment.asn.organization if enrichment.asn else None,
            observed_asn_count=len(enrichment.asn_coverage.distinct_asns),
        )

    def _evidence_coverage(self, enrichment: EnrichmentResult) -> float:
        """How much of the possible enrichment picture we actually have, 0-100.

        A simple, documented weighting — not itself a model output. Each of
        the five providers contributes an equal fixed share; a domain with no
        certificate on file, or one not serving TLS at all (both common and
        neither inherently suspicious), will always show less than full
        coverage, which is the honest answer.
        """
        coverage = 0.0
        if enrichment.dns and enrichment.dns.records:
            coverage += 20
        if enrichment.rdap and enrichment.rdap.registrar:
            coverage += 20
        if enrichment.certificate_transparency and enrichment.certificate_transparency.certificate:
            coverage += 20
        if enrichment.live_tls and enrichment.live_tls.certificate:
            coverage += 20
        if enrichment.asn_coverage.successful:
            coverage += 20
        return coverage

    def _summary_text(self, hostname: str, risk_category: RiskCategory) -> str:
        """The one-line verdict shown at the top of an investigation.

        Keyed off the risk category *after* the evidence floor has been
        applied, so the sentence can never disagree with the badge above it.
        Keying it off coverage directly would put a "has not been assessed"
        summary on a target the floor deliberately left classified as
        suspicious — a hostname that looks like a phishing lure keeps that
        verdict whether or not it resolves.
        """
        if risk_category == RiskCategory.UNASSESSED:
            return INSUFFICIENT_EVIDENCE_SUMMARY.format(hostname=hostname)
        if risk_category == RiskCategory.CRITICAL:
            return (
                f"{hostname} exhibits strong, corroborated indicators of active phishing infrastructure, "
                "including brand impersonation and newly provisioned hosting."
            )
        if risk_category == RiskCategory.HIGH_RISK:
            return f"{hostname} shows multiple concerning signals across URL semantics and infrastructure that are commonly associated with phishing campaigns."
        if risk_category == RiskCategory.SUSPICIOUS:
            return f"{hostname} has a small number of signals that warrant caution, though no single indicator is conclusive on its own."
        if risk_category == RiskCategory.GUARDED:
            return f"{hostname} shows minor signals worth noting, but nothing that individually or collectively points to malicious intent."
        # LOW. Deliberately not "was not associated with risk indicators" —
        # that reads as a cleared verdict and implies a comprehensive
        # infrastructure examination. The pipeline only knows that a fixed
        # set of lexical and structural heuristics did not match; that is an
        # absence of adverse signal, not a verification. See
        # `backend/README.md`'s "Credibility audit: the LOW verdict is not a
        # safety claim".
        return (
            f"{hostname} did not match any of PhishScan's current phishing heuristics, and no adverse "
            "indicators were found in the evidence collected. This is an absence of signal, not a "
            "verified all-clear."
        )
