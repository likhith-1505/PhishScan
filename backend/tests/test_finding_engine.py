from __future__ import annotations

from datetime import UTC, datetime

from domain.findings.enums import Severity
from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.models import (
    CertificateInfo,
    InfrastructureEdge,
    InfrastructureGraph,
    InfrastructureNode,
)
from domain.investigation.url import NormalizedUrl
from domain.models.detection import SemanticSignal, SignalFeature
from providers.rdap.interface import RdapResult
from providers.tls.interface import TlsInspectionResult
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
    return EnrichmentResult(hostname=_URL.hostname, dns=None, rdap=None, certificate_transparency=None, asn=None)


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
    def test_no_evidence_produces_the_fallback_finding(self) -> None:
        findings = FindingEngine().generate(_URL, _empty_enrichment(), _bare_graph(), _semantic())

        assert len(findings) == 1
        assert findings[0].severity == Severity.LOW
        assert findings[0].title == "No Corroborating Findings"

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

        finding = next(f for f in findings if f.title == "Structurally Similar Domain Cluster")
        assert finding.severity == Severity.HIGH
        assert finding.evidence[0].value == "secure-paypal-verify-portal.xyz"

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
