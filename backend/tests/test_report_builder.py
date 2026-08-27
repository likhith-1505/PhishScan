from __future__ import annotations

from datetime import UTC, datetime

from domain.findings.enums import Severity
from domain.findings.models import Evidence, Finding
from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.models import InfrastructureEdge, InfrastructureGraph, InfrastructureNode
from domain.investigation.diagnostics import InvestigationDiagnostics
from domain.investigation.enums import Classification, GraphContextStrength, RiskCategory
from domain.investigation.models import InvestigationResult
from domain.report.models import ModelStatus
from services.investigation.orchestrator import InvestigationService
from services.report.builder import ReportBuilder
from tests.conftest import LEGITIMATE_HOSTNAME, PHISHING_HOSTNAME, TEST_PROVENANCE
from utils.clock import FixedClock


def _is_ct_evidence_source(source: str) -> bool:
    """The report's certificate-transparency evidence-source entry, whichever
    service supplied it. The label names the answering provider now (crt.sh or
    its Cert Spotter fallback) rather than a hardcoded "crt.sh" — see
    `services/report/builder.py::_ct_evidence_source_label`."""
    return source == "crt.sh" or source.startswith("Certificate Transparency")


class TestSeveritySorting:
    async def test_findings_are_sorted_highest_severity_first(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        report = ReportBuilder().build(result)

        assert len(report.findings) > 1
        severities = [f.severity for f in report.findings]
        order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]
        ranks = [order.index(s) for s in severities]
        assert ranks == sorted(ranks)

    async def test_no_findings_produces_an_empty_but_valid_findings_list(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        report = ReportBuilder().build(result.model_copy(update={"findings": []}))

        assert report.findings == []


class TestExecutiveSummary:
    async def test_narrative_mentions_domain_verdict_and_risk_score(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        report = ReportBuilder().build(result)

        narrative = report.executive_summary.narrative
        assert result.domain in narrative
        assert f"{result.risk_score:.0f}/100" in narrative
        assert report.executive_summary.findings_count == len(result.findings)
        assert report.executive_summary.related_domains_count == result.related_domains_total
        assert report.executive_summary.evidence_coverage == result.evidence_coverage

    async def test_zero_findings_uses_singular_grammar(self, investigation_service: InvestigationService) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        report = ReportBuilder().build(result.model_copy(update={"findings": []}))

        assert "No findings were identified" in report.executive_summary.narrative


class TestRecommendation:
    async def test_critical_recommends_treating_as_high_risk(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        report = ReportBuilder().build(result.model_copy(update={"risk_category": RiskCategory.CRITICAL}))

        assert "high risk" in report.recommendation.lower()
        assert "investigate associated infrastructure" in report.recommendation.lower()

    async def test_suspicious_recommends_additional_verification(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        report = ReportBuilder().build(result.model_copy(update={"risk_category": RiskCategory.SUSPICIOUS}))

        assert report.recommendation == "Perform additional verification before trusting the target."

    async def test_low_does_not_overstate_a_clean_bill_of_health(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        report = ReportBuilder().build(result.model_copy(update={"risk_category": RiskCategory.LOW}))

        assert report.recommendation == "No strong malicious indicators were identified in the available evidence."
        # Must never claim more than "no indicators were found" — not "is safe".
        assert "safe" not in report.recommendation.lower()


class TestMetadata:
    async def test_report_id_is_derived_from_investigation_id(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        report = ReportBuilder().build(result)

        assert report.metadata.investigation_id == result.id
        assert result.id in report.metadata.report_id
        assert report.metadata.report_version == "PhishScan Report v1.0"
        assert report.metadata.domain == result.domain
        assert report.metadata.target_url == result.url

    async def test_generated_at_comes_from_the_injected_clock(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        fixed_instant = datetime(2030, 5, 1, 8, 30, tzinfo=UTC)
        report = ReportBuilder(clock=FixedClock(fixed_instant)).build(result)

        assert report.metadata.generated_at == fixed_instant

    async def test_model_status_is_carried_from_the_investigation(
        self, investigation_service: InvestigationService
    ) -> None:
        """The report reports what the investigation recorded — it does not
        re-derive it, which is how the two could have disagreed."""
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")

        mock_report = ReportBuilder().build(
            result.model_copy(update={"model_status": ModelStatus.EXPERIMENTAL})
        )
        real_report = ReportBuilder().build(
            result.model_copy(update={"model_status": ModelStatus.PRODUCTION})
        )

        assert mock_report.assessment.model_status is ModelStatus.EXPERIMENTAL
        assert real_report.assessment.model_status is ModelStatus.PRODUCTION
        assert any("experimental" in d.lower() for d in mock_report.disclaimers)
        assert not any("experimental" in d.lower() for d in real_report.disclaimers)


class TestMissingEvidence:
    async def test_no_certificate_reports_ct_absence_not_tls_absence(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        # Both blanked: the CT row is gated on `certificate_transparency_certificate`,
        # not `certificate` (see `TestCertificateTransparencyIsIndependentOfLiveTls`
        # below) — this test is specifically about the case where *neither*
        # exists, so it has to blank both to still exercise that case.
        report = ReportBuilder().build(
            result.model_copy(update={"certificate": None, "certificate_transparency_certificate": None})
        )

        ct_section = next(s for s in report.technical_evidence if s.heading == "Certificate Transparency")
        ct_value = ct_section.rows[0].value
        assert ct_value is not None
        assert "no certificate transparency evidence" in ct_value.lower()
        assert "no tls certificate" not in ct_value.lower()
        assert "no tls" not in ct_value.lower()

        cert_section = next(s for s in report.technical_evidence if s.heading == "TLS Certificate")
        assert cert_section.rows[0].value is None  # renders as "Not available"

        assert not any(_is_ct_evidence_source(entry.source) for entry in report.evidence_sources)

    async def test_missing_registrar_and_asn_render_as_none_not_fabricated(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        blanked_infra = result.infrastructure.model_copy(
            update={
                "registrar": None,
                "registered_on": None,
                "domain_age_days": None,
                "asn": None,
                "asn_organization": None,
                "hosting_provider": None,
            }
        )
        report = ReportBuilder().build(result.model_copy(update={"infrastructure": blanked_infra}))

        registrar_section = next(s for s in report.technical_evidence if s.heading == "Registrar")
        assert all(row.value is None for row in registrar_section.rows)
        assert not any(entry.source == "RDAP" for entry in report.evidence_sources)
        assert not any(entry.source == "ASN" for entry in report.evidence_sources)

    async def test_no_dns_records_produces_a_placeholder_nameserver_row(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        report = ReportBuilder().build(result.model_copy(update={"dns_records": []}))

        ns_section = next(s for s in report.technical_evidence if s.heading == "Nameservers")
        assert len(ns_section.rows) == 1
        assert ns_section.rows[0].value is None
        assert not any(entry.source == "DNS" for entry in report.evidence_sources)


class TestCertificateTransparencyIsIndependentOfLiveTls:
    """The live TLS handshake and a public CT log are separate observations —
    `certificate` and `certificate_transparency_certificate` on
    `InvestigationResult` — and are routinely different certificates for the
    same domain (a rotated CA leaves old CT entries; a domain can have
    live TLS with no CT history at all, or CT history with no live TLS up
    right now). The report's "Certificate Transparency" row and its `crt.sh`
    evidence-source entry used to be gated on `certificate` (the live one)
    instead of `certificate_transparency_certificate`, so they reported the
    wrong fact whenever the two diverged — see
    `services/report/builder.py::_ct_evidence_logged`.
    """

    async def test_live_certificate_present_but_no_ct_record_reports_ct_absence(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        assert result.certificate is not None  # the mock investigation has both by default
        report = ReportBuilder().build(result.model_copy(update={"certificate_transparency_certificate": None}))

        ct_section = next(s for s in report.technical_evidence if s.heading == "Certificate Transparency")
        assert ct_section.rows[0].value is not None
        assert "no certificate transparency evidence" in ct_section.rows[0].value.lower()

        cert_section = next(s for s in report.technical_evidence if s.heading == "TLS Certificate")
        assert cert_section.rows[0].value is not None  # the live certificate is still shown

        assert not any(_is_ct_evidence_source(entry.source) for entry in report.evidence_sources)

    async def test_ct_record_present_but_no_live_certificate_reports_ct_evidence(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        assert result.certificate_transparency_certificate is not None
        report = ReportBuilder().build(result.model_copy(update={"certificate": None}))

        ct_section = next(s for s in report.technical_evidence if s.heading == "Certificate Transparency")
        ct_value = ct_section.rows[0].value
        assert ct_value is not None
        assert "no certificate transparency evidence" not in ct_value.lower()
        assert result.certificate_transparency_certificate.issuer in ct_value

        cert_section = next(s for s in report.technical_evidence if s.heading == "TLS Certificate")
        assert cert_section.rows[0].value is None  # no live certificate to show

        # The fixture's CT provider is the simulator (`mock_ct`), so the report
        # must not attribute the record to a specific real service — the entry
        # is present but generic. `test_ct_failover_provenance.py` covers the
        # crt.sh / Cert Spotter attribution against the real providers.
        ct_entries = [e for e in report.evidence_sources if _is_ct_evidence_source(e.source)]
        assert ct_entries == [e for e in report.evidence_sources if e.source == "Certificate Transparency"]

    async def test_ct_row_never_names_the_live_certificates_issuer_when_they_differ(
        self, investigation_service: InvestigationService
    ) -> None:
        """The two certificates can genuinely differ — a rotated CA is the
        common real-world case. The CT row must describe the CT certificate,
        never the live one, when they disagree."""
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        assert result.certificate_transparency_certificate is not None
        assert result.certificate is not None
        different_ct_cert = result.certificate_transparency_certificate.model_copy(
            update={"issuer": "Old CA That No Longer Issues For This Domain"}
        )
        report = ReportBuilder().build(result.model_copy(update={"certificate_transparency_certificate": different_ct_cert}))

        ct_section = next(s for s in report.technical_evidence if s.heading == "Certificate Transparency")
        ct_value = ct_section.rows[0].value
        assert ct_value is not None
        assert "Old CA That No Longer Issues For This Domain" in ct_value
        assert result.certificate.issuer not in ct_value


def _single_node_graph(domain: str) -> InfrastructureGraph:
    return InfrastructureGraph(
        nodes=[InfrastructureNode(provenance=TEST_PROVENANCE, id="n1", type=NodeType.DOMAIN, label=domain, is_subject=True)],
        edges=[],
    )


class TestSparseGraph:
    async def test_target_only_graph_has_zero_degree_and_no_neighbors(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        sparse = result.model_copy(
            update={
                "infrastructure_graph": _single_node_graph(result.domain),
                "graph_context_strength": GraphContextStrength.LIMITED,
                "related_domains_total": 0,
            }
        )
        report = ReportBuilder().build(sparse)

        ctx = report.infrastructure.graph_context
        assert ctx.node_count == 1
        assert ctx.edge_count == 0
        assert ctx.target_degree == 0
        assert ctx.neighbor_count == 0
        assert any("no infrastructure relationships" in o.lower() for o in report.infrastructure.observations)
        assert any("limited" in o.lower() for o in report.infrastructure.observations)

    async def test_empty_graph_does_not_crash_the_builder(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        empty = result.model_copy(update={"infrastructure_graph": InfrastructureGraph(nodes=[], edges=[])})

        report = ReportBuilder().build(empty)
        assert report.infrastructure.graph_context.node_count == 0


class TestGraphRenderingData:
    async def test_target_degree_counts_only_edges_touching_the_subject(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        report = ReportBuilder().build(result)

        graph = result.infrastructure_graph
        subject_id = next(n.id for n in graph.nodes if n.is_subject)
        expected_degree = sum(1 for e in graph.edges if e.source == subject_id or e.target == subject_id)

        assert report.infrastructure.graph_context.target_degree == expected_degree
        assert report.infrastructure.graph.nodes == graph.nodes
        assert report.infrastructure.graph.edges == graph.edges

    def test_graph_with_a_non_subject_first_node_still_resolves_a_subject(self) -> None:
        graph = InfrastructureGraph(
            nodes=[
                InfrastructureNode(provenance=TEST_PROVENANCE, id="ip1", type=NodeType.IP, label="1.2.3.4"),
                InfrastructureNode(provenance=TEST_PROVENANCE, id="dom1", type=NodeType.DOMAIN, label="example.com", is_subject=True),
            ],
            edges=[InfrastructureEdge(provenance=TEST_PROVENANCE, id="e1", source="dom1", target="ip1", type=EdgeType.RESOLVES_TO)],
        )
        result = InvestigationResult(
            id="inv_test",
            url="https://example.com",
            domain="example.com",
            status="completed",  # type: ignore[arg-type]
            classification=Classification.LEGITIMATE,
            risk_category=RiskCategory.LOW,
            risk_score=5,
            model_confidence=80,
            evidence_coverage=100,
            semantic_score=0,
            graph_signal=10,
            graph_context_strength=GraphContextStrength.MODERATE,
            submitted_at=datetime(2026, 1, 1, tzinfo=UTC),
            completed_at=datetime(2026, 1, 1, tzinfo=UTC),
            summary="test",
            infrastructure={},  # type: ignore[arg-type]
            findings=[
                Finding(
                    id="FS-001",
                    severity=Severity.LOW,
                    title="Test finding",
                    description="d",
                    evidence=[Evidence(type="t", label="l", value="v")],
                    why_it_matters="w",
                    recommendation="r",
                )
            ],
            infrastructure_graph=graph,
            related_domains_total=0,
            suspicious_neighbors_count=0,
            diagnostics=InvestigationDiagnostics(
                graph_construction_duration_ms=1.0,
                total_duration_ms=10.0,
                graph_node_count=len(graph.nodes),
                graph_edge_count=len(graph.edges),
            ),
        )
        report = ReportBuilder().build(result)
        assert report.infrastructure.graph_context.target_degree == 1
        assert report.infrastructure.graph_context.neighbor_count == 1
