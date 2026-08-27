"""Turns a completed `InvestigationResult` into a `SecurityReport`.

Everything here is a pure, deterministic transformation of already-computed
investigation data:

- No network requests, no provider calls (`services/enrichment` already ran
  before this point).
- No ML inference (`services/detection` already ran before this point).
- No LLM calls, ever — the executive summary and recommendation are built
  from fixed string templates over structured fields, not generated prose.

That's what makes `ReportBuilder.build` cheap to call repeatedly and safe to
unit-test without mocking anything external.
"""

from __future__ import annotations

from domain.findings.enums import SEVERITY_ORDER
from domain.infrastructure.models import CertificateInfo, InfrastructureGraph
from domain.infrastructure.provenance import EvidenceSource
from domain.investigation.enums import (
    Classification,
    GraphContextStrength,
    GraphEvaluationState,
    RiskCategory,
)
from domain.investigation.models import InvestigationResult
from domain.report.models import (
    Assessment,
    EvidenceSourceEntry,
    ExecutiveSummary,
    GraphContextSummary,
    InfrastructureAnalysis,
    ModelStatus,
    ReportFinding,
    ReportMetadata,
    SecurityReport,
    TechnicalEvidenceRow,
    TechnicalEvidenceSection,
)
from utils.clock import Clock, SystemClock
from utils.ids import new_report_id

_RISK_CATEGORY_LABEL: dict[RiskCategory, str] = {
    RiskCategory.UNASSESSED: "Not Assessed",
    RiskCategory.LOW: "Low",
    RiskCategory.GUARDED: "Guarded",
    RiskCategory.SUSPICIOUS: "Suspicious",
    RiskCategory.HIGH_RISK: "High Risk",
    RiskCategory.CRITICAL: "Critical",
}

_CLASSIFICATION_LABEL: dict[Classification, str] = {
    Classification.INSUFFICIENT_EVIDENCE: "not assessed",
    Classification.LEGITIMATE: "legitimate",
    Classification.SUSPICIOUS: "suspicious",
    Classification.PHISHING: "phishing",
}

_GRAPH_CONTEXT_LABEL: dict[GraphContextStrength, str] = {
    GraphContextStrength.LIMITED: "limited",
    GraphContextStrength.MODERATE: "moderate",
    GraphContextStrength.RICH: "rich",
}

# Deterministic disposition text, keyed by risk category — see the
# milestone brief's "RECOMMENDATION" section for the exact CRITICAL/
# SUSPICIOUS/LOW wording this mirrors. GUARDED and HIGH_RISK fill the two
# gaps the brief didn't spell out, at the same register as their neighbors.
_RECOMMENDATION: dict[RiskCategory, str] = {
    # Deliberately does not recommend anything about the target itself. There
    # is nothing to base a recommendation on, and "no indicators were
    # identified" would read as reassurance drawn from evidence that was
    # never collected.
    RiskCategory.UNASSESSED: (
        "No infrastructure evidence was collected, so this target has not been assessed. "
        "Re-run the investigation once the unavailable providers recover; do not read this "
        "as a clean result."
    ),
    RiskCategory.LOW: "No strong malicious indicators were identified in the available evidence.",
    RiskCategory.GUARDED: (
        "Minor signals were observed, none individually conclusive. Standard caution applies; "
        "re-check if the target's infrastructure or behavior changes."
    ),
    RiskCategory.SUSPICIOUS: "Perform additional verification before trusting the target.",
    RiskCategory.HIGH_RISK: (
        "Treat the target as high risk. Investigate associated infrastructure and avoid "
        "interacting with it until additional verification is complete."
    ),
    RiskCategory.CRITICAL: (
        "Treat the target as high risk and investigate associated infrastructure before "
        "allowing interaction."
    ),
}

_GENERAL_DISCLAIMER = (
    "PhishScan findings reflect the evidence available to the investigation at the time of "
    "analysis. Missing or unavailable enrichment does not imply that no corresponding "
    "infrastructure exists."
)
_EXPERIMENTAL_MODEL_DISCLAIMER = (
    "Model assessment is experimental and should not be interpreted as independently validated "
    "production detection. Observed infrastructure and findings are independent of this "
    "assessment and are not affected by it."
)
_NO_CT_EVIDENCE = (
    "No certificate transparency evidence was found. This does not confirm the absence of a "
    "TLS certificate — self-signed and unlogged certificates are not visible to certificate "
    "transparency."
)


def _ct_evidence_logged(ct_certificate: CertificateInfo) -> str:
    """The CT log entry, not the live certificate — see `_technical_evidence`.

    Deliberately does not say "see the TLS Certificate section above": that
    section renders `investigation.certificate` (the live handshake), which
    is routinely a *different* certificate than the one a CT log recorded —
    a domain that has since rotated CAs still has CT entries naming the
    previous issuer, and a domain with no live TLS at all can still have CT
    history. Pointing at a section that may say "Not available" for the
    domain the CT log just confirmed evidence for is exactly the confusion
    this sentence exists to avoid.
    """
    return f"A certificate transparency log entry was found for this domain, issued by {ct_certificate.issuer}."


# The CT stage has two independent services behind it (see
# `providers/ct/failover.py`): crt.sh is the primary, and the failover queries
# Cert Spotter whenever crt.sh returns no certificate — which, with crt.sh
# returning 502s for extended periods, is routine. The evidence-source entry
# must name the service that actually answered: a Cert Spotter certificate
# labelled "crt.sh" attributes real evidence to a service that returned an
# error. The answering provider's identity rides on the graph's CT certificate
# node provenance (`EnrichmentSource.provider`, never configuration).
_CT_EVIDENCE_SOURCE_LABELS: dict[str, str] = {
    "crt_sh": "Certificate Transparency (crt.sh)",
    "cert_spotter": "Certificate Transparency (Cert Spotter)",
}
_CT_EVIDENCE_SOURCE_FALLBACK = "Certificate Transparency"


def _ct_evidence_source_label(investigation: InvestigationResult) -> str:
    """Name the CT service that supplied the certificate this report describes.

    Read from the graph's certificate-transparency node, whose provenance
    carries the identity of the provider that actually answered. Falls back to
    the bare category when that identity is unavailable (a record persisted
    before provenance carried it) or when the data was simulated — in neither
    case may the report claim a specific real service.
    """
    graph = investigation.infrastructure_graph
    for node in graph.nodes:
        if node.provenance.source is EvidenceSource.CERTIFICATE_TRANSPARENCY:
            return _CT_EVIDENCE_SOURCE_LABELS.get(
                node.provenance.provider or "", _CT_EVIDENCE_SOURCE_FALLBACK
            )
    # When the CT certificate is byte-identical to the one served live, the two
    # observations merge into a single node that keeps the directly-observed
    # (live TLS) provenance — the CT attribution then rides on the
    # `observed_in_ct` edge instead. See `GraphBuilder.build`.
    for edge in graph.edges:
        if edge.provenance.source is EvidenceSource.CERTIFICATE_TRANSPARENCY:
            return _CT_EVIDENCE_SOURCE_LABELS.get(
                edge.provenance.provider or "", _CT_EVIDENCE_SOURCE_FALLBACK
            )
    return _CT_EVIDENCE_SOURCE_FALLBACK


def _subject_node_id(graph: InfrastructureGraph) -> str | None:
    for node in graph.nodes:
        if node.is_subject:
            return node.id
    return None


def _graph_context_summary(
    investigation: InvestigationResult,
) -> GraphContextSummary:
    graph = investigation.infrastructure_graph
    subject_id = _subject_node_id(graph)
    neighbor_ids: set[str] = set()
    target_degree = 0
    if subject_id is not None:
        for edge in graph.edges:
            if edge.source == subject_id:
                neighbor_ids.add(edge.target)
                target_degree += 1
            elif edge.target == subject_id:
                neighbor_ids.add(edge.source)
                target_degree += 1

    return GraphContextSummary(
        evaluation_state=investigation.graph_evaluation_state,
        strength=investigation.graph_context_strength,
        node_count=len(graph.nodes),
        edge_count=len(graph.edges),
        target_degree=target_degree,
        neighbor_count=len(neighbor_ids),
        related_domain_count=investigation.related_domains_total,
    )


def _infrastructure_observations(investigation: InvestigationResult, context: GraphContextSummary) -> list[str]:
    observations: list[str] = []
    if context.edge_count > 0:
        observations.append(
            f"{context.edge_count} infrastructure relationship"
            f"{'s were' if context.edge_count != 1 else ' was'} observed connecting the target to "
            f"{context.neighbor_count} distinct piece{'s' if context.neighbor_count != 1 else ''} of "
            "infrastructure."
        )
    elif investigation.graph_evaluation_state is GraphEvaluationState.NO_OBSERVED_INFRASTRUCTURE:
        # Not the same sentence as "no relationships were observed": here no
        # infrastructure was observed at all, so the infrastructure signal is
        # the absence of an assessment rather than the result of one.
        observations.append(
            "No infrastructure was observed for the target, so its infrastructure could not be "
            "assessed. This is not a statement that the target has none."
        )
    else:
        observations.append("No infrastructure relationships were observed for the target.")

    if context.related_domain_count > 0:
        observations.append(
            f"{context.related_domain_count} related domain"
            f"{'s' if context.related_domain_count != 1 else ''} "
            f"{'share' if context.related_domain_count != 1 else 'shares'} infrastructure with the target "
            f"({investigation.suspicious_neighbors_count} flagged as suspicious or worse)."
        )

    if context.strength is GraphContextStrength.LIMITED:
        observations.append(
            "Graph context for this investigation is limited — this reflects how much "
            "infrastructure evidence was available, not the safety of the target."
        )

    return observations


def _technical_evidence(investigation: InvestigationResult) -> list[TechnicalEvidenceSection]:
    infra = investigation.infrastructure
    nameservers = [record.value for record in investigation.dns_records if record.type == "NS"]
    certificate = investigation.certificate
    # Deliberately the CT record, not `certificate` above: the two are
    # independent observations (a live handshake vs. a public log entry) and
    # are routinely different certificates for the same domain — see
    # `_ct_evidence_logged`.
    ct_certificate = investigation.certificate_transparency_certificate

    sections = [
        TechnicalEvidenceSection(
            heading="Domain",
            rows=[
                TechnicalEvidenceRow(label="Domain", value=investigation.domain),
                TechnicalEvidenceRow(label="Target URL", value=investigation.url),
            ],
        ),
        TechnicalEvidenceSection(
            heading="IP",
            rows=[TechnicalEvidenceRow(label="IP address", value=infra.ip_address)],
        ),
        TechnicalEvidenceSection(
            # These rows describe the primary address named in the section
            # above, not the domain's hosting as a whole — a domain can resolve
            # into several networks. "Networks observed" makes that explicit
            # rather than leaving a single ASN to be read as the only one.
            heading="ASN",
            rows=[
                TechnicalEvidenceRow(label="ASN", value=infra.asn),
                TechnicalEvidenceRow(label="Organization", value=infra.asn_organization),
                TechnicalEvidenceRow(label="Country", value=infra.country),
                TechnicalEvidenceRow(label="Hosting provider", value=infra.hosting_provider),
                TechnicalEvidenceRow(
                    label="Networks observed",
                    value=(
                        str(infra.observed_asn_count) if infra.observed_asn_count > 1 else None
                    ),
                ),
            ],
        ),
        TechnicalEvidenceSection(
            heading="Registrar",
            rows=[
                TechnicalEvidenceRow(label="Registrar", value=infra.registrar),
                TechnicalEvidenceRow(
                    label="Registered on",
                    value=infra.registered_on.date().isoformat() if infra.registered_on else None,
                ),
                TechnicalEvidenceRow(
                    label="Domain age (days)",
                    value=str(infra.domain_age_days) if infra.domain_age_days is not None else None,
                ),
            ],
        ),
        TechnicalEvidenceSection(
            heading="Nameservers",
            rows=(
                [TechnicalEvidenceRow(label="Nameserver", value=ns) for ns in nameservers]
                if nameservers
                else [TechnicalEvidenceRow(label="Nameservers", value=None)]
            ),
        ),
        TechnicalEvidenceSection(
            heading="TLS Certificate",
            rows=(
                [
                    TechnicalEvidenceRow(label="Issuer", value=certificate.issuer),
                    TechnicalEvidenceRow(label="Subject", value=certificate.subject),
                    TechnicalEvidenceRow(label="Valid from", value=certificate.valid_from.date().isoformat()),
                    TechnicalEvidenceRow(label="Valid to", value=certificate.valid_to.date().isoformat()),
                    TechnicalEvidenceRow(label="Serial number", value=certificate.serial_number),
                    TechnicalEvidenceRow(label="Self-signed", value="Yes" if certificate.is_self_signed else "No"),
                ]
                if certificate
                else [TechnicalEvidenceRow(label="Certificate", value=None)]
            ),
        ),
        TechnicalEvidenceSection(
            heading="Certificate Transparency",
            # A deliberate exception to "unavailable -> None": the honest
            # distinction between "no CT evidence" and "no TLS certificate"
            # (see the report-engine brief's §24) needs its own sentence,
            # not a bare "Not available". Gated on `ct_certificate`, not
            # `certificate` — the live TLS handshake and the CT log are
            # independent observations, and were previously conflated here:
            # a domain with live TLS but no CT history read as "CT evidence
            # found", and one with CT history but no live TLS read as "no CT
            # evidence" — both backwards.
            rows=[
                TechnicalEvidenceRow(
                    label="CT evidence",
                    value=_ct_evidence_logged(ct_certificate) if ct_certificate else _NO_CT_EVIDENCE,
                )
            ],
        ),
        TechnicalEvidenceSection(
            heading="Observation Timestamps",
            rows=[
                TechnicalEvidenceRow(label="Submitted", value=investigation.submitted_at.isoformat()),
                TechnicalEvidenceRow(
                    label="Completed",
                    value=investigation.completed_at.isoformat() if investigation.completed_at else None,
                ),
                TechnicalEvidenceRow(
                    label="Registration observed",
                    value=infra.registered_on.isoformat() if infra.registered_on else None,
                ),
            ],
        ),
    ]
    return sections


def _evidence_sources(investigation: InvestigationResult) -> list[EvidenceSourceEntry]:
    infra = investigation.infrastructure
    sources: list[EvidenceSourceEntry] = []

    if investigation.dns_records:
        sources.append(
            EvidenceSourceEntry(
                source="DNS",
                contribution=f"Resolved {len(investigation.dns_records)} DNS record(s) for the target.",
            )
        )
    if infra.registrar or infra.registered_on:
        sources.append(
            EvidenceSourceEntry(source="RDAP", contribution="Registration, registrar, and registrant details.")
        )
    # Gated on the CT record, not the live certificate — this line reports
    # what a CT log search contributed, and that search never observes a live
    # handshake. `source` names the service that actually answered (crt.sh or
    # its Cert Spotter fallback), read from provenance rather than assumed.
    if investigation.certificate_transparency_certificate:
        sources.append(
            EvidenceSourceEntry(
                source=_ct_evidence_source_label(investigation),
                contribution="Certificate issuance and validity details.",
            )
        )
    if infra.asn:
        sources.append(
            EvidenceSourceEntry(
                source="ASN",
                contribution=(
                    "Network operator attribution for each resolved address."
                    if infra.observed_asn_count > 1
                    else "Network operator attribution for the hosting IP."
                ),
            )
        )
    return sources


def _executive_summary(investigation: InvestigationResult, context: GraphContextSummary) -> ExecutiveSummary:
    verdict_label = _RISK_CATEGORY_LABEL[investigation.risk_category]
    # Only stated when the heuristics reached an *adverse* classification.
    # "classified as legitimate" reads as a determination that the site is
    # legitimate; all the pipeline knows for a low score is that its fixed
    # heuristics did not match. "classified as phishing/suspicious" is a real
    # claim the rules make, and is kept. See `backend/README.md`'s
    # "Credibility audit: the LOW verdict is not a safety claim".
    classification_clause = (
        f" (classified as {_CLASSIFICATION_LABEL[investigation.classification]})"
        if investigation.classification in (Classification.PHISHING, Classification.SUSPICIOUS)
        else ""
    )
    disposition = _RECOMMENDATION[investigation.risk_category]

    findings_count = len(investigation.findings)
    findings_clause = (
        f"{findings_count} finding{'s were' if findings_count != 1 else ' was'} identified"
        if findings_count
        else "No findings were identified"
    )

    if investigation.risk_category is RiskCategory.UNASSESSED:
        # A separate sentence rather than the template above, which would
        # read "assessed it as Not Assessed ... with a risk score of 3/100".
        # The score is a real number the detectors produced, but with no
        # evidence behind it there is nothing for it to be a score *of*, and
        # printing it invites exactly the reading this state exists to
        # prevent.
        narrative = (
            f"PhishScan investigated {investigation.domain} but could not assess it: no "
            f"infrastructure evidence was collected. {findings_clause}. Infrastructure evidence "
            f"coverage was {investigation.evidence_coverage:.0f}%. No risk score is reported, "
            f"because there is no evidence for one to be based on. {disposition}"
        )
    else:
        narrative = (
            f"PhishScan investigated {investigation.domain} and assessed it as {verdict_label} risk"
            f"{classification_clause}, with a risk score of "
            f"{investigation.risk_score:.0f}/100. {findings_clause}. Infrastructure evidence coverage "
            f"was {investigation.evidence_coverage:.0f}%, with {_GRAPH_CONTEXT_LABEL[context.strength]} "
            f"graph context ({context.node_count} node(s), {context.edge_count} relationship(s), "
            f"{context.related_domain_count} related domain(s)). {disposition}"
        )

    return ExecutiveSummary(
        narrative=narrative,
        findings_count=findings_count,
        related_domains_count=investigation.related_domains_total,
        evidence_coverage=investigation.evidence_coverage,
        recommended_disposition=disposition,
    )


class ReportBuilder:
    """Builds a `SecurityReport` from a completed `InvestigationResult`.

    Takes an injectable `Clock` (see `utils.clock`) purely for
    `generated_at` — every other field is copied or derived from the
    investigation itself, so two calls against the same investigation and
    the same clock produce byte-identical reports.
    """

    def __init__(self, clock: Clock | None = None) -> None:
        self._clock = clock or SystemClock()

    def build(self, investigation: InvestigationResult) -> SecurityReport:
        context = _graph_context_summary(investigation)
        # Read straight off the investigation — one source of truth. This used
        # to re-derive it from `is_mock`, which is exactly how a report could
        # have disagreed with the investigation it describes.
        model_status = investigation.model_status

        findings = [
            ReportFinding(
                id=finding.id,
                severity=finding.severity,
                title=finding.title,
                description=finding.description,
                evidence=list(finding.evidence),
                why_it_matters=finding.why_it_matters,
                recommendation=finding.recommendation,
            )
            for finding in sorted(
                investigation.findings,
                key=lambda f: SEVERITY_ORDER.index(f.severity),
                reverse=True,
            )
        ]

        disclaimers = [_GENERAL_DISCLAIMER]
        if model_status is ModelStatus.EXPERIMENTAL:
            disclaimers.append(_EXPERIMENTAL_MODEL_DISCLAIMER)

        return SecurityReport(
            metadata=ReportMetadata(
                report_id=new_report_id(investigation.id),
                investigation_id=investigation.id,
                generated_at=self._clock.now(),
                target_url=investigation.url,
                domain=investigation.domain,
                verdict=investigation.risk_category,
                classification=investigation.classification,
                # `None`, not the computed number: `ReportMetadata.risk_score`
                # is optional precisely so a report can decline to state one,
                # and a score with no evidence behind it is a number the
                # reader would take at face value on a printed page.
                risk_score=(
                    None
                    if investigation.risk_category is RiskCategory.UNASSESSED
                    else investigation.risk_score
                ),
            ),
            executive_summary=_executive_summary(investigation, context),
            assessment=Assessment(
                verdict=investigation.risk_category,
                classification=investigation.classification,
                risk_score=investigation.risk_score,
                model_confidence=investigation.model_confidence,
                evidence_coverage=investigation.evidence_coverage,
                model_status=model_status,
            ),
            findings=findings,
            infrastructure=InfrastructureAnalysis(
                graph=investigation.infrastructure_graph,
                graph_context=context,
                observations=_infrastructure_observations(investigation, context),
            ),
            technical_evidence=_technical_evidence(investigation),
            evidence_sources=_evidence_sources(investigation),
            recommendation=_RECOMMENDATION[investigation.risk_category],
            disclaimers=disclaimers,
        )
