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
            findings.append(
                Finding(
                    id=fid,
                    severity=Severity.HIGH,
                    title="Structurally Similar Domain Cluster",
                    description=(
                        f"This domain shares infrastructure with {len(siblings)} other recently "
                        "observed domain(s) that follow the same naming pattern."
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
                        "Domains that share infrastructure with a cluster of similarly-named domains "
                        "are frequently provisioned by the same operator."
                    ),
                    recommendation="Investigate the related domains for the same infrastructure pattern before trusting any of them.",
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
            fid = next_id()
            findings.append(
                Finding(
                    id=fid,
                    severity=Severity.LOW,
                    title="No Corroborating Findings",
                    description="Semantic, infrastructure, and certificate checks did not surface a notable pattern for this domain.",
                    evidence=_with_ids(
                        fid,
                        [
                            Evidence(
                                type="summary",
                                label="Checks run",
                                value="Semantic, infrastructure, certificate",
                                source="model",
                            )
                        ],
                    ),
                    why_it_matters="Absence of findings reduces likelihood of malicious intent but is not a guarantee of safety.",
                    recommendation="Standard browsing caution still applies; re-check if the domain's behaviour changes.",
                )
            )

        return findings
