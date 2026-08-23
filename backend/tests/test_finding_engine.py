from __future__ import annotations

from datetime import UTC, datetime

from domain.findings.enums import Severity
from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.models import (
    CertificateInfo,
    DnsRecord,
    InfrastructureEdge,
    InfrastructureGraph,
    InfrastructureNode,
)
from domain.investigation.diagnostics import ProviderDiagnostic, ProviderStatus
from domain.investigation.url import NormalizedUrl
from domain.models.detection import SemanticSignal, SignalFeature
from providers.asn.interface import AsnResult
from providers.dns.interface import DnsLookupResult
from providers.rdap.interface import RdapResult
from providers.source import EnrichmentSource
from providers.tls.interface import TlsInspectionResult
from services.enrichment.asn_coverage import AsnCoverage
from services.enrichment.models import EnrichmentResult
from services.findings.engine import FindingEngine
from tests.conftest import TEST_PROVENANCE

_NOW = datetime(2026, 1, 1, tzinfo=UTC)
_URL = NormalizedUrl(
    original="https://secure-paypal-verify.xyz/login",
    scheme="https",
    hostname="secure-paypal-verify.xyz",
    port=None,
    path="/login",
    query=None,
    canonical="https://secure-paypal-verify.xyz/login",
)


def _bare_graph() -> InfrastructureGraph:
    return InfrastructureGraph(
        nodes=[InfrastructureNode(provenance=TEST_PROVENANCE, id="domain", type=NodeType.DOMAIN, label=_URL.hostname, is_subject=True)],
        edges=[],
    )


def _empty_enrichment() -> EnrichmentResult:
    return EnrichmentResult(hostname=_URL.hostname, dns=None, rdap=None, certificate_transparency=None, asn_coverage=AsnCoverage())


def _semantic(*feature_names: str) -> SemanticSignal:
    values = {
        "brand_lookalike": "paypal",
        "suspicious_keyword": "true",
        "low_cost_tld": ".xyz",
        "subdomain_depth": "0",
    }
    return SemanticSignal(
        score=50, confidence=70, features=[SignalFeature(name=n, value=values[n]) for n in feature_names]
    )


class TestFindingEngine:
    def test_no_provider_data_at_all_reports_insufficient_evidence(self) -> None:
        """The distinction this rule exists to draw. Nothing was observed, so
        nothing has been cleared — reporting "checks did not surface a notable
        pattern" here would present absence of evidence as evidence of
        absence."""
        findings = FindingEngine().generate(_URL, _empty_enrichment(), _bare_graph(), _semantic())

        assert len(findings) == 1
        assert findings[0].title == "Insufficient Evidence"
        assert findings[0].severity == Severity.LOW
        checks = next(e for e in findings[0].evidence if e.label == "Checks completed")
        assert "None" in checks.value

    def test_completed_checks_with_nothing_notable_reports_no_corroborating_findings(self) -> None:
        """The other branch: providers did return data, and none of the rules
        fired. That is a real conclusion, and the evidence names the checks
        that actually ran rather than a fixed list."""
        enrichment = _empty_enrichment().model_copy(
            update={
                "dns": DnsLookupResult(
                    hostname=_URL.hostname,
                    records=[DnsRecord(type="A", value="203.0.113.5", ttl=300)],
                    source=EnrichmentSource(provider="dns_resolver", retrieved_at=_NOW),
                ),
                "asn_coverage": AsnCoverage.of(AsnResult(
                    ip_address="203.0.113.5",
                    asn="AS64500",
                    organization="Example Networks",
                    source=EnrichmentSource(provider="team_cymru", retrieved_at=_NOW),
                )),
            }
        )

        findings = FindingEngine().generate(_URL, enrichment, _bare_graph(), _semantic())

        assert len(findings) == 1
        assert findings[0].title == "No Corroborating Findings"
        checks = next(e for e in findings[0].evidence if e.label == "Checks completed")
        assert checks.value == "DNS, network ownership"

    def test_a_failed_provider_is_named_rather_than_glossed_over(self) -> None:
        enrichment = _empty_enrichment().model_copy(
            update={
                "dns": DnsLookupResult(
                    hostname=_URL.hostname,
                    records=[DnsRecord(type="A", value="203.0.113.5", ttl=300)],
                    source=EnrichmentSource(provider="dns_resolver", retrieved_at=_NOW),
                ),
                "diagnostics": [
                    ProviderDiagnostic(
                        provider="certificate_transparency",
                        status=ProviderStatus.FAILED,
                        duration_ms=1200.0,
                        error_code="ct_unavailable",
                    )
                ],
            }
        )

        findings = FindingEngine().generate(_URL, enrichment, _bare_graph(), _semantic())

        unavailable = next(e for e in findings[0].evidence if e.label == "Providers unavailable")
        assert unavailable.value == "certificate_transparency"
        assert "did not respond" in findings[0].why_it_matters

    def test_brand_lookalike_produces_a_critical_finding_with_evidence(self) -> None:
        findings = FindingEngine().generate(_URL, _empty_enrichment(), _bare_graph(), _semantic("brand_lookalike"))

        brand_finding = next(f for f in findings if f.title == "Brand Impersonation Pattern")
        assert brand_finding.severity == Severity.CRITICAL
        assert any(e.value == "paypal" for e in brand_finding.evidence)

    def test_recent_registration_produces_a_high_severity_finding(self) -> None:
        enrichment = _empty_enrichment().model_copy(
            update={"rdap": RdapResult(hostname=_URL.hostname, registrar="Cheap Registrar", registered_on=_NOW, domain_age_days=5)}
        )

        findings = FindingEngine().generate(_URL, enrichment, _bare_graph(), _semantic())

        finding = next(f for f in findings if f.title == "Recently Registered Domain")
        assert finding.severity == Severity.HIGH
        assert "5 day(s)" in finding.description

    def test_old_registration_does_not_produce_a_recency_finding(self) -> None:
        enrichment = _empty_enrichment().model_copy(
            update={
                "rdap": RdapResult(
                    hostname=_URL.hostname, registrar="Established Registrar", registered_on=_NOW, domain_age_days=4000
                )
            }
        )

        findings = FindingEngine().generate(_URL, enrichment, _bare_graph(), _semantic())

        assert not any(f.title == "Recently Registered Domain" for f in findings)

    def test_structurally_similar_siblings_produce_a_cluster_finding(self) -> None:
        graph = InfrastructureGraph(
            nodes=[
                InfrastructureNode(provenance=TEST_PROVENANCE, id="domain", type=NodeType.DOMAIN, label=_URL.hostname, is_subject=True),
                InfrastructureNode(provenance=TEST_PROVENANCE, id="sibling_0", type=NodeType.DOMAIN, label="secure-paypal-verify-portal.xyz"),
            ],
            edges=[InfrastructureEdge(provenance=TEST_PROVENANCE, id="e1", source="domain", target="sibling_0", type=EdgeType.STRUCTURALLY_IDENTICAL_TO)],
        )

        findings = FindingEngine().generate(_URL, _empty_enrichment(), graph, _semantic())

        finding = next(f for f in findings if f.title == "Shared Certificate Domain Cluster")
        # LOW without corroboration: this graph carries a shared certificate and
        # nothing else, which is the normal state of almost every real domain.
        assert finding.severity == Severity.LOW
        assert finding.evidence[0].value == "secure-paypal-verify-portal.xyz"

    def test_a_shared_certificate_is_elevated_only_when_something_else_corroborates(self) -> None:
        """The same graph, twice, differing only in whether the semantic
        detector independently flagged the domain. Sharing a certificate is
        near-universal, so it earns HIGH only alongside corroboration that was
        already established elsewhere — no new analysis happens here."""
        graph = InfrastructureGraph(
            nodes=[
                InfrastructureNode(provenance=TEST_PROVENANCE, id="domain", type=NodeType.DOMAIN, label=_URL.hostname, is_subject=True),
                InfrastructureNode(provenance=TEST_PROVENANCE, id="sibling_0", type=NodeType.DOMAIN, label="sibling.example"),
            ],
            edges=[InfrastructureEdge(provenance=TEST_PROVENANCE, id="e1", source="domain", target="sibling_0", type=EdgeType.STRUCTURALLY_IDENTICAL_TO)],
        )

        plain = FindingEngine().generate(_URL, _empty_enrichment(), graph, _semantic())
        flagged = FindingEngine().generate(_URL, _empty_enrichment(), graph, _semantic("brand_lookalike"))

        assert next(f for f in plain if f.title == "Shared Certificate Domain Cluster").severity == Severity.LOW
        assert next(f for f in flagged if f.title == "Shared Certificate Domain Cluster").severity == Severity.HIGH

    def test_the_cluster_finding_claims_no_analysis_it_did_not_perform(self) -> None:
        """It used to describe the siblings as "recently observed domain(s)
        that follow the same naming pattern". Neither recency nor naming
        similarity is computed anywhere in this pipeline."""
        graph = InfrastructureGraph(
            nodes=[
                InfrastructureNode(provenance=TEST_PROVENANCE, id="domain", type=NodeType.DOMAIN, label=_URL.hostname, is_subject=True),
                InfrastructureNode(provenance=TEST_PROVENANCE, id="sibling_0", type=NodeType.DOMAIN, label="sibling.example"),
            ],
            edges=[InfrastructureEdge(provenance=TEST_PROVENANCE, id="e1", source="domain", target="sibling_0", type=EdgeType.STRUCTURALLY_IDENTICAL_TO)],
        )

        finding = next(
            f
            for f in FindingEngine().generate(_URL, _empty_enrichment(), graph, _semantic())
            if f.title == "Shared Certificate Domain Cluster"
        )
        prose = f"{finding.description} {finding.why_it_matters}".lower()
        assert "naming pattern" not in prose
        assert "recently observed" not in prose

    def test_self_signed_certificate_produces_a_medium_finding(self) -> None:
        certificate = CertificateInfo(
            issuer="Self-signed",
            subject=_URL.hostname,
            valid_from=_NOW,
            valid_to=_NOW,
            serial_number="ABC",
            is_self_signed=True,
            days_until_expiry=4,
        )
        # A *live* observation, not a CT entry: crt.sh only ever contains
        # CA-issued certificates, so a self-signed one can only be seen by
        # actually connecting. Supplying this via `certificate_transparency`
        # (as this test used to) asserted a situation that cannot occur.
        enrichment = _empty_enrichment().model_copy(
            update={
                "live_tls": TlsInspectionResult(
                    hostname=_URL.hostname, certificate=certificate, san_names=[_URL.hostname]
                )
            }
        )

        findings = FindingEngine().generate(_URL, enrichment, _bare_graph(), _semantic())

        finding = next(f for f in findings if f.title == "Self-Signed TLS Certificate")
        assert finding.severity == Severity.MEDIUM

    def test_low_cost_tld_produces_a_medium_finding(self) -> None:
        findings = FindingEngine().generate(_URL, _empty_enrichment(), _bare_graph(), _semantic("low_cost_tld"))

        finding = next(f for f in findings if f.title == "Low-Cost Top-Level Domain")
        assert finding.severity == Severity.MEDIUM
        assert finding.evidence[0].value == ".xyz"

    def test_finding_ids_are_sequential(self) -> None:
        findings = FindingEngine().generate(
            _URL, _empty_enrichment(), _bare_graph(), _semantic("brand_lookalike", "low_cost_tld")
        )

        assert [f.id for f in findings] == [f"FS-{i:03d}" for i in range(1, len(findings) + 1)]
