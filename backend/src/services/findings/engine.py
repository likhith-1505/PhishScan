"""Turns structured evidence into curated `Finding`s.

Deliberately rule-based and deterministic — it does not run a model and
does not duplicate one. It only reads what the enrichment stage, the graph,
and the semantic detector's own reported features already established, and
decides which of those observations are worth surfacing as a finding, with
a plain-language reason and recommendation attached.

No natural-language generation happens here or anywhere in this pipeline —
every string below is a fixed template filled in with structured values.

Every `Evidence` item gets a deterministic id and, where — and only where —
it genuinely corresponds to a real graph node/edge, `entity_id`/
`relationship_id` and a real `observed_at` timestamp: this is what makes
the finding → evidence → graph entity → source → timestamp chain the
Evidence & Assessment Center walks actually navigable. An evidence item
that isn't backed by a graph entity (a URL-semantics observation about the
hostname string itself, for instance) simply leaves those fields `None` —
never a fabricated link.
"""

from __future__ import annotations

from domain.findings.enums import Severity
from domain.findings.models import Evidence, Finding
from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.models import InfrastructureGraph
from domain.investigation.url import NormalizedUrl
from domain.models.detection import SemanticSignal
from services.enrichment.models import EnrichmentResult
from utils.ids import evidence_id, finding_id


def _feature(signal: SemanticSignal, name: str) -> str | None:
    return next((f.value for f in signal.features if f.name == name), None)


def _with_ids(finding_id_value: str, items: list[Evidence]) -> list[Evidence]:
    return [
        item.model_copy(update={"id": evidence_id(finding_id_value, i + 1)})
        for i, item in enumerate(items)
    ]


class FindingEngine:
    @staticmethod
    def _completed_checks(enrichment: EnrichmentResult) -> list[str]:
        """The checks that genuinely produced something to reason about.

        Read from the provider results themselves, not from a fixed list — a
        provider that failed contributed no check, however much the summary
        would like to claim otherwise.
        """
        checks: list[str] = []
        if enrichment.dns and enrichment.dns.records:
            checks.append("DNS")
        if enrichment.rdap and enrichment.rdap.registrar:
            checks.append("registration")
        if enrichment.live_tls and enrichment.live_tls.certificate:
            checks.append("live TLS certificate")
        if enrichment.certificate_transparency and enrichment.certificate_transparency.certificate:
            checks.append("certificate transparency")
        if enrichment.asn:
            checks.append("network ownership")
        return checks

    def _baseline_finding(self, fid: str, enrichment: EnrichmentResult) -> Finding:
        """The result when no specific rule fired.

        Two genuinely different situations were previously reported with one
        reassuring sentence: "checks did not surface a notable pattern". That
        is a real conclusion when the checks ran and found nothing, and a
        false one when they could not run at all — a domain whose DNS returns
        nothing and whose registration lookup fails has not been cleared of
        anything, and saying otherwise disguises absence of evidence as
        evidence of absence. The two are now distinct findings, and which one
        applies is decided by which providers actually returned data.
        """
        checks = self._completed_checks(enrichment)
        failed = [d.provider for d in enrichment.diagnostics if not d.success]

        if not checks:
            evidence = [
                Evidence(
                    type="summary",
                    label="Checks completed",
                    value="None — no enrichment provider returned usable data",
                    source="model",
                )
            ]
            if failed:
                evidence.append(
                    Evidence(
                        type="summary",
                        label="Providers unavailable",
                        value=", ".join(sorted(failed)),
                        source="model",
                    )
                )
            return Finding(
                id=fid,
                severity=Severity.LOW,
                title="Insufficient Evidence",
                description=(
                    "No enrichment provider returned usable data for this domain, so no assessment "
                    "could be made either way."
                ),
                evidence=_with_ids(fid, evidence),
                why_it_matters=(
                    "This is not a clean result. Nothing was observed about this domain, which is a "
                    "different situation from having observed it and found nothing of concern."
                ),
                recommendation=(
                    "Re-run the investigation once the unavailable providers recover, and treat the "
                    "domain as unassessed until then."
                ),
            )

        return Finding(
            id=fid,
            severity=Severity.LOW,
            title="No Corroborating Findings",
            description=(
                f"{', '.join(checks).capitalize()} checks completed and did not surface a notable "
                "pattern for this domain."
            ),
            evidence=_with_ids(
                fid,
                [
                    Evidence(
                        type="summary",
                        label="Checks completed",
                        # The checks that actually ran, listed by name — not a
                        # fixed "Semantic, infrastructure, certificate" string
                        # that stayed the same whether or not any of them did.
                        value=", ".join(checks),
                        source="model",
                    ),
                    *(
                        [
                            Evidence(
                                type="summary",
                                label="Providers unavailable",
                                value=", ".join(sorted(failed)),
                                source="model",
                            )
                        ]
                        if failed
                        else []
                    ),
                ],
            ),
            why_it_matters=(
                "Absence of findings across the checks that completed reduces likelihood of malicious "
                "intent, but is not a guarantee of safety"
                + (
                    ", and some providers did not respond for this domain."
                    if failed
                    else "."
                )
            ),
            recommendation="Standard browsing caution still applies; re-check if the domain's behaviour changes.",
        )

    def generate(
        self,
        url: NormalizedUrl,
        enrichment: EnrichmentResult,
        graph: InfrastructureGraph,
        semantic: SemanticSignal,
    ) -> list[Finding]:
        findings: list[Finding] = []
        sequence = 0

        def next_id() -> str:
            nonlocal sequence
            sequence += 1
            return finding_id(sequence)

        subject_id = next((n.id for n in graph.nodes if n.is_subject), None)

        matched_brand = _feature(semantic, "brand_lookalike")
        if matched_brand:
            fid = next_id()
            findings.append(
                Finding(
                    id=fid,
                    severity=Severity.CRITICAL,
                    title="Brand Impersonation Pattern",
                    description=(
                        "The hostname incorporates a well-known brand name it has no ownership "
                        "relationship with, structured to resemble that brand's real domain."
                    ),
                    evidence=_with_ids(
                        fid,
                        [
                            Evidence(
                                type="hostname",
                                label="Hostname",
                                value=url.hostname,
                                source="url_semantics",
                                entity_id=subject_id,
                            ),
                            Evidence(
                                type="lexical_match",
                                label="Matched brand token",
                                value=matched_brand,
                                source="url_semantics",
                            ),
                        ],
                    ),
                    why_it_matters=(
                        "Brand impersonation is the single strongest predictor of "
                        "credential-phishing intent across observed campaigns."
                    ),
                    recommendation="Do not enter credentials on this domain. Verify the brand's URL directly from a bookmark or search.",
                )
            )

        if enrichment.rdap and enrichment.rdap.is_recently_registered:
            age = enrichment.rdap.domain_age_days
            fid = next_id()
            findings.append(
                Finding(
                    id=fid,
                    severity=Severity.HIGH,
                    title="Recently Registered Domain",
                    description=(
                        f"This domain was registered {age} day(s) ago, placing it well inside the "
                        "window most associated with short-lived phishing infrastructure."
                    ),
                    evidence=_with_ids(
                        fid,
                        [
                            Evidence(
                                type="domain_age",
                                label="Domain age",
                                value=f"{age} days",
                                source="rdap",
                                entity_id=subject_id,
                                observed_at=enrichment.rdap.source.retrieved_at
                                if enrichment.rdap.source
                                else None,
                            ),
                        ],
                    ),
                    why_it_matters="Domains used in active phishing campaigns are disproportionately new, often registered within days of use.",
                    recommendation="Treat new domains requesting credentials or payment information with elevated caution.",
                )
            )

        related_domain_edges = {
            edge.target: edge
            for edge in graph.edges
            if edge.type == EdgeType.STRUCTURALLY_IDENTICAL_TO
        }
        if related_domain_edges:
            siblings = [
                (node, related_domain_edges[node.id])
                for node in graph.nodes
                if node.id in related_domain_edges
            ]
            fid = next_id()
            # Sharing a certificate is not, on its own, evidence of anything:
            # every organisation serving more than one hostname from one
            # certificate produces this relationship, and wikipedia.org (41
            # SANs), google.com (65) and microsoft.com (163) all do. It becomes
            # interesting when something *else* about the domain already looks
            # wrong — so the severity follows the corroboration that has
            # already been established, rather than being asserted at HIGH for
            # a near-universal property.
            #
            # No new analysis is performed here; `semantic` is an input this
            # method already receives, and both features below are ones the
            # semantic detector already reported.
            corroborated = bool(
                _feature(semantic, "brand_lookalike") or _feature(semantic, "suspicious_keyword")
            )
            findings.append(
                Finding(
                    id=fid,
                    severity=Severity.HIGH if corroborated else Severity.LOW,
                    title="Shared Certificate Domain Cluster",
                    description=(
                        f"This domain's TLS certificate also covers {len(siblings)} other domain(s)."
                        + (
                            " The domain independently shows semantic indicators, so the operator it "
                            "shares infrastructure with is worth examining."
                            if corroborated
                            else " This is common for legitimate multi-domain certificates."
                        )
                    ),
                    evidence=_with_ids(
                        fid,
                        [
                            Evidence(
                                type="related_domain",
                                label=f"Related domain {i + 1}",
                                value=node.label,
                                source="derived-from-observation",
                                entity_id=node.id,
                                relationship_id=edge.id,
                                observed_at=edge.first_seen,
                            )
                            for i, (node, edge) in enumerate(siblings[:3])
                        ],
                    ),
                    why_it_matters=(
                        "Domains sharing a certificate are served by the same operator. That is "
                        "routine for an organisation's own properties, and meaningful only when the "
                        "operator is already in question — no naming-pattern or recency analysis is "
                        "performed here, and none is implied."
                    ),
                    recommendation=(
                        "Review the related domains if this domain is otherwise suspect; shared "
                        "certificates alone are not grounds for concern."
                    ),
                )
            )

        # The live certificate, not the CT one — a CT log by construction
        # contains only CA-issued certificates, so this finding could never
        # fire against CT evidence. See providers/ct/crt_sh.py's docstring.
        certificate = (
            enrichment.live_tls.certificate
            if enrichment.live_tls
            else None
        )
        if certificate and certificate.is_self_signed:
            # Specifically the live-TLS node, not merely "a certificate node":
            # the graph can legitimately hold a CT node alongside it, and
            # pointing this finding's evidence at the wrong one would attribute
            # a self-signed observation to a log entry that cannot be one.
            presents_cert_edge = next(
                (e for e in graph.edges if e.type == EdgeType.PRESENTS_CERT), None
            )
            cert_node = next(
                (
                    n
                    for n in graph.nodes
                    if n.type == NodeType.TLS_CERTIFICATE
                    and presents_cert_edge is not None
                    and n.id == presents_cert_edge.target
                ),
                None,
            )
            fid = next_id()
            findings.append(
                Finding(
                    id=fid,
                    severity=Severity.MEDIUM,
                    title="Self-Signed TLS Certificate",
                    description="The site's TLS certificate is self-signed rather than issued by a recognized public certificate authority.",
                    evidence=_with_ids(
                        fid,
                        [
                            Evidence(
                                type="certificate",
                                label="Issuer",
                                value="Self-signed",
                                source="live_tls",
                                entity_id=cert_node.id if cert_node else None,
                                relationship_id=presents_cert_edge.id
                                if presents_cert_edge
                                else None,
                                observed_at=cert_node.first_seen if cert_node else None,
                            )
                        ],
                    ),
                    why_it_matters="Legitimate production services overwhelmingly use publicly trusted certificate authorities.",
                    recommendation="Treat self-signed certificates on consumer-facing login pages as a strong caution signal.",
                )
            )

        low_cost_tld = _feature(semantic, "low_cost_tld")
        if low_cost_tld:
            fid = next_id()
            findings.append(
                Finding(
                    id=fid,
                    severity=Severity.MEDIUM,
                    title="Low-Cost Top-Level Domain",
                    description=(
                        f"The domain is registered under a TLD ({low_cost_tld}) disproportionately "
                        "used for disposable phishing infrastructure."
                    ),
                    evidence=_with_ids(
                        fid,
                        [
                            Evidence(
                                type="tld",
                                label="Top-level domain",
                                value=low_cost_tld,
                                source="url_semantics",
                                entity_id=subject_id,
                            )
                        ],
                    ),
                    why_it_matters="Low-cost TLDs lower the barrier to registering large numbers of short-lived lookalike domains.",
                    recommendation="Weigh this alongside other signals; the TLD alone is not conclusive.",
                )
            )

        if not findings:
            findings.append(self._baseline_finding(next_id(), enrichment))

        return findings
