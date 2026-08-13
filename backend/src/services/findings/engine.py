"""Turns structured evidence into curated `Finding`s.

Deliberately rule-based and deterministic — it does not run a model and
does not duplicate one. It only reads what the enrichment stage, the graph,
and the semantic detector's own reported features already established, and
decides which of those observations are worth surfacing as a finding, with
a plain-language reason and recommendation attached.

No natural-language generation happens here or anywhere in this pipeline —
every string below is a fixed template filled in with structured values.
"""

from __future__ import annotations

from domain.findings.enums import Severity
from domain.findings.models import Evidence, Finding
from domain.infrastructure.enums import EdgeType
from domain.infrastructure.models import InfrastructureGraph
from domain.investigation.url import NormalizedUrl
from domain.models.detection import SemanticSignal
from services.enrichment.models import EnrichmentResult
from utils.ids import finding_id


def _feature(signal: SemanticSignal, name: str) -> str | None:
    return next((f.value for f in signal.features if f.name == name), None)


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

        matched_brand = _feature(semantic, "brand_lookalike")
        if matched_brand:
            findings.append(
                Finding(
                    id=next_id(),
                    severity=Severity.CRITICAL,
                    title="Brand Impersonation Pattern",
                    description=(
                        "The hostname incorporates a well-known brand name it has no ownership "
                        "relationship with, structured to resemble that brand's real domain."
                    ),
                    evidence=[
                        Evidence(type="hostname", label="Hostname", value=url.hostname, source="url_semantics"),
                        Evidence(
                            type="lexical_match",
                            label="Matched brand token",
                            value=matched_brand,
                            source="url_semantics",
                        ),
                    ],
                    why_it_matters=(
                        "Brand impersonation is the single strongest predictor of "
                        "credential-phishing intent across observed campaigns."
                    ),
                    recommendation="Do not enter credentials on this domain. Verify the brand's URL directly from a bookmark or search.",
                )
            )

        if enrichment.rdap and enrichment.rdap.is_recently_registered:
            age = enrichment.rdap.domain_age_days
            findings.append(
                Finding(
                    id=next_id(),
                    severity=Severity.HIGH,
                    title="Recently Registered Domain",
                    description=(
                        f"This domain was registered {age} day(s) ago, placing it well inside the "
                        "window most associated with short-lived phishing infrastructure."
                    ),
                    evidence=[
                        Evidence(type="domain_age", label="Domain age", value=f"{age} days", source="rdap"),
                    ],
                    why_it_matters="Domains used in active phishing campaigns are disproportionately new, often registered within days of use.",
                    recommendation="Treat new domains requesting credentials or payment information with elevated caution.",
                )
            )

        related_domains = [
            edge.target for edge in graph.edges if edge.type == EdgeType.STRUCTURALLY_IDENTICAL_TO
        ]
        if related_domains:
            sibling_labels = [node.label for node in graph.nodes if node.id in related_domains]
            findings.append(
                Finding(
                    id=next_id(),
                    severity=Severity.HIGH,
                    title="Structurally Similar Domain Cluster",
                    description=(
                        f"This domain shares infrastructure with {len(sibling_labels)} other recently "
                        "observed domain(s) that follow the same naming pattern."
                    ),
                    evidence=[
                        Evidence(type="related_domain", label=f"Related domain {i + 1}", value=label, source="graph")
                        for i, label in enumerate(sibling_labels[:3])
                    ],
                    why_it_matters=(
                        "Domains that share infrastructure with a cluster of similarly-named domains "
                        "are frequently provisioned by the same operator."
                    ),
                    recommendation="Investigate the related domains for the same infrastructure pattern before trusting any of them.",
                )
            )

        certificate = enrichment.certificate_transparency.certificate if enrichment.certificate_transparency else None
        if certificate and certificate.is_self_signed:
            findings.append(
                Finding(
                    id=next_id(),
                    severity=Severity.MEDIUM,
                    title="Self-Signed TLS Certificate",
                    description="The site's TLS certificate is self-signed rather than issued by a recognized public certificate authority.",
                    evidence=[Evidence(type="certificate", label="Issuer", value="Self-signed", source="crt_sh")],
                    why_it_matters="Legitimate production services overwhelmingly use publicly trusted certificate authorities.",
                    recommendation="Treat self-signed certificates on consumer-facing login pages as a strong caution signal.",
                )
            )

        low_cost_tld = _feature(semantic, "low_cost_tld")
        if low_cost_tld:
            findings.append(
                Finding(
                    id=next_id(),
                    severity=Severity.MEDIUM,
                    title="Low-Cost Top-Level Domain",
                    description=(
                        f"The domain is registered under a TLD ({low_cost_tld}) disproportionately "
                        "used for disposable phishing infrastructure."
                    ),
                    evidence=[Evidence(type="tld", label="Top-level domain", value=low_cost_tld, source="url_semantics")],
                    why_it_matters="Low-cost TLDs lower the barrier to registering large numbers of short-lived lookalike domains.",
                    recommendation="Weigh this alongside other signals; the TLD alone is not conclusive.",
                )
            )

        if not findings:
            findings.append(
                Finding(
                    id=next_id(),
                    severity=Severity.LOW,
                    title="No Corroborating Findings",
                    description="Semantic, infrastructure, and certificate checks did not surface a notable pattern for this domain.",
                    evidence=[
                        Evidence(
                            type="summary",
                            label="Checks run",
                            value="Semantic, infrastructure, certificate",
                            source="model",
                        )
                    ],
                    why_it_matters="Absence of findings reduces likelihood of malicious intent but is not a guarantee of safety.",
                    recommendation="Standard browsing caution still applies; re-check if the domain's behaviour changes.",
                )
            )

        return findings
