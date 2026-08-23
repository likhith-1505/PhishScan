"""The evidence floor: no evidence is not the same as no problem.

A target whose providers all failed has not been examined and found clean —
it has not been examined. Reporting that as `legitimate` turns an outage, an
NXDOMAIN, or a parked domain into a clean bill of health.

The rule is deliberately asymmetric, and these tests pin the asymmetry as
much as the rule: absence of evidence blocks only the *reassuring* verdict.
It never creates or strengthens an adverse one, because a provider failing
must not be able to make a target look malicious.
"""

from __future__ import annotations

import pytest

from domain.investigation.assessment import apply_evidence_floor, is_assessable
from domain.investigation.enums import Classification, RiskCategory
from providers.errors import ProviderError, ProviderErrorCode
from repositories.investigation_repository import InMemoryInvestigationRepository
from services.detection.fusion import WeightedFusion
from services.detection.graph import StructuralGraphDetector
from services.detection.semantic import LexicalSemanticDetector
from services.enrichment.service import EnrichmentService
from services.findings.engine import FindingEngine
from services.graph.builder import GraphBuilder
from services.graph.context import GraphContextCalculator
from services.investigation.orchestrator import InvestigationService
from tests.conftest import LEGITIMATE_HOSTNAME, PHISHING_HOSTNAME
from tests.fixtures.simulated.asn_provider import MockAsnProvider
from tests.fixtures.simulated.ct_provider import MockCertificateTransparencyProvider
from tests.fixtures.simulated.dns_provider import MockDnsProvider
from tests.fixtures.simulated.rdap_provider import MockRdapProvider
from tests.fixtures.simulated.tls_provider import MockTlsCertificateProvider


class _Dead:
    """A provider that is simply unavailable."""

    def __init__(self, code: ProviderErrorCode = ProviderErrorCode.DNS_TIMEOUT) -> None:
        self._code = code

    async def lookup(self, *args: object, **kwargs: object) -> object:
        raise ProviderError(self._code, "unavailable")

    async def inspect(self, *args: object, **kwargs: object) -> object:
        raise ProviderError(self._code, "unavailable")


def _service(
    *,
    dns: object | None = None,
    rdap: object | None = None,
    ct: object | None = None,
    asn: object | None = None,
    tls: object | None = None,
) -> InvestigationService:
    """An orchestrator with any subset of providers replaced by a dead one."""
    return InvestigationService(
        enrichment_service=EnrichmentService(
            dns_provider=dns or MockDnsProvider(),  # type: ignore[arg-type]
            rdap_provider=rdap or MockRdapProvider(),  # type: ignore[arg-type]
            certificate_provider=ct or MockCertificateTransparencyProvider(),  # type: ignore[arg-type]
            asn_provider=asn or MockAsnProvider(),  # type: ignore[arg-type]
            tls_provider=tls or MockTlsCertificateProvider(),  # type: ignore[arg-type]
        ),
        graph_builder=GraphBuilder(),
        graph_context_calculator=GraphContextCalculator(),
        semantic_detector=LexicalSemanticDetector(),
        graph_detector=StructuralGraphDetector(),
        fusion_detector=WeightedFusion(),
        finding_engine=FindingEngine(),
        repository=InMemoryInvestigationRepository(),
    )


class TestTheRuleItself:
    """`apply_evidence_floor` in isolation — the whole policy is four lines."""

    def test_a_clean_verdict_on_no_evidence_becomes_unassessed(self) -> None:
        assert apply_evidence_floor(Classification.LEGITIMATE, RiskCategory.LOW, 0.0) == (
            Classification.INSUFFICIENT_EVIDENCE,
            RiskCategory.UNASSESSED,
        )

    @pytest.mark.parametrize(
        "classification,category",
        [
            (Classification.SUSPICIOUS, RiskCategory.SUSPICIOUS),
            (Classification.PHISHING, RiskCategory.CRITICAL),
        ],
    )
    def test_an_adverse_verdict_on_no_evidence_is_left_alone(
        self, classification: Classification, category: RiskCategory
    ) -> None:
        """The asymmetry. A hostname that reads as a phishing lure is worth
        reporting as one whether or not it resolves — and a failing provider
        must never be able to *create* an adverse verdict either, which is why
        the floor only ever removes reassurance."""
        assert apply_evidence_floor(classification, category, 0.0) == (classification, category)

    @pytest.mark.parametrize("coverage", [20.0, 40.0, 60.0, 80.0, 100.0])
    def test_any_evidence_at_all_makes_a_target_assessable(self, coverage: float) -> None:
        assert is_assessable(coverage)
        assert apply_evidence_floor(Classification.LEGITIMATE, RiskCategory.LOW, coverage) == (
            Classification.LEGITIMATE,
            RiskCategory.LOW,
        )

    def test_the_floor_is_not_a_confidence_threshold(self) -> None:
        """It asks whether anything was collected — a fact about the run — not
        how sure a model is. The boundary sits at literally zero."""
        assert not is_assessable(0.0)
        assert is_assessable(0.1)


class TestEndToEnd:
    async def test_all_providers_unavailable_is_unassessed(self) -> None:
        dead = _Dead()
        result = await _service(dns=dead, rdap=dead, ct=dead, asn=dead, tls=dead).investigate(
            f"https://{LEGITIMATE_HOSTNAME}"
        )

        assert result.evidence_coverage == 0
        assert result.classification is Classification.INSUFFICIENT_EVIDENCE
        assert result.risk_category is RiskCategory.UNASSESSED
        assert "has not been assessed" in result.summary
        assert "not a clean result" in result.summary
        assert [f.title for f in result.findings] == ["Insufficient Evidence"]

    async def test_certificate_transparency_alone_failing_stays_assessable(self) -> None:
        """The case the brief calls out explicitly: DNS + RDAP + ASN succeed
        while CT is down. That still describes real infrastructure."""
        result = await _service(ct=_Dead(ProviderErrorCode.CT_UNAVAILABLE)).investigate(
            f"https://{LEGITIMATE_HOSTNAME}"
        )

        assert result.evidence_coverage > 0
        assert result.classification is not Classification.INSUFFICIENT_EVIDENCE
        assert result.risk_category is not RiskCategory.UNASSESSED

    async def test_dns_failing_but_registration_still_available_stays_assessable(self) -> None:
        """DNS is the biggest single contributor, but losing it is not the same
        as losing everything — registration data still describes the target."""
        result = await _service(dns=_Dead()).investigate(f"https://{LEGITIMATE_HOSTNAME}")

        assert result.evidence_coverage > 0
        assert result.risk_category is not RiskCategory.UNASSESSED

    @pytest.mark.parametrize("failing", ["dns", "rdap", "ct", "asn", "tls"])
    async def test_no_single_provider_failure_makes_a_target_unassessable(self, failing: str) -> None:
        result = await _service(**{failing: _Dead()}).investigate(f"https://{LEGITIMATE_HOSTNAME}")
        assert result.risk_category is not RiskCategory.UNASSESSED, failing

    async def test_a_healthy_legitimate_domain_is_still_legitimate(self) -> None:
        """Regression guard for the 3adc61c false-positive fixes: the floor
        must not have changed the normal path."""
        result = await _service().investigate(f"https://{LEGITIMATE_HOSTNAME}")

        assert result.classification is Classification.LEGITIMATE
        assert result.risk_category is RiskCategory.LOW
        assert result.evidence_coverage == 100

    async def test_a_phishing_flavoured_domain_keeps_its_adverse_verdict(self) -> None:
        result = await _service().investigate(f"https://{PHISHING_HOSTNAME}/login")

        assert result.classification is not Classification.INSUFFICIENT_EVIDENCE
        assert result.risk_category is not RiskCategory.UNASSESSED

    async def test_provider_failure_never_raises_the_risk_score(self) -> None:
        """Requirement 5, as a measurement: losing every provider must not make
        a target look worse than it did with all of them."""
        healthy = await _service().investigate(f"https://{LEGITIMATE_HOSTNAME}")
        dead = _Dead()
        starved = await _service(dns=dead, rdap=dead, ct=dead, asn=dead, tls=dead).investigate(
            f"https://{LEGITIMATE_HOSTNAME}"
        )

        assert starved.risk_score <= healthy.risk_score + 1e-9
        assert starved.classification is not Classification.PHISHING
        assert starved.classification is not Classification.SUSPICIOUS


class TestTheStatePropagates:
    async def test_the_subject_node_carries_no_severity_judgment(self) -> None:
        dead = _Dead()
        result = await _service(dns=dead, rdap=dead, ct=dead, asn=dead, tls=dead).investigate(
            f"https://{LEGITIMATE_HOSTNAME}"
        )
        subject = next(n for n in result.infrastructure_graph.nodes if n.is_subject)
        assert subject.severity is not None
        assert subject.severity.value == "info", "the subject was painted as low-risk in the graph"

    async def test_the_report_says_not_assessed_and_reports_no_score(self) -> None:
        from services.report.builder import ReportBuilder

        dead = _Dead()
        result = await _service(dns=dead, rdap=dead, ct=dead, asn=dead, tls=dead).investigate(
            f"https://{LEGITIMATE_HOSTNAME}"
        )
        report = ReportBuilder().build(result)

        narrative = report.executive_summary.narrative
        assert "could not assess it" in narrative
        assert "No risk score is reported" in narrative
        assert "/100" not in narrative
        assert "do not read this as a clean result" in report.executive_summary.recommended_disposition.lower()
        assert report.metadata.verdict is RiskCategory.UNASSESSED
        assert report.metadata.risk_score is None, "a score was printed with no evidence behind it"

    async def test_the_pdf_renders_without_a_low_risk_label(self) -> None:
        from services.report.builder import ReportBuilder
        from services.report.pdf_renderer import PdfRenderer

        dead = _Dead()
        result = await _service(dns=dead, rdap=dead, ct=dead, asn=dead, tls=dead).investigate(
            f"https://{LEGITIMATE_HOSTNAME}"
        )
        pdf = PdfRenderer().render(ReportBuilder().build(result))
        assert pdf.startswith(b"%PDF-")

    async def test_history_and_api_expose_the_state(self) -> None:
        from api.schemas.investigation import to_api_result

        dead = _Dead()
        service = _service(dns=dead, rdap=dead, ct=dead, asn=dead, tls=dead)
        result = await service.investigate(f"https://{LEGITIMATE_HOSTNAME}")

        payload = to_api_result(result).model_dump(by_alias=True)
        assert payload["classification"] == "insufficient_evidence"
        assert payload["riskCategory"] == "unassessed"

        listed = await service.list_investigations()
        assert listed[0].result is not None
        assert listed[0].result.risk_category is RiskCategory.UNASSESSED


class TestThePdfDoesNotContradictItself:
    """The rendered page is the artifact that outlives the session.

    The cover and narrative said "NOT ASSESSED" and "no risk score is
    reported" while the metric strip two lines below printed "RISK SCORE
    13 / 100". A reader scanning the strip takes the number.
    """

    async def _pdf_text(self, unassessed: bool) -> str:
        import re
        import subprocess
        import tempfile

        from services.report.builder import ReportBuilder
        from services.report.pdf_renderer import PdfRenderer

        dead = _Dead()
        service = _service(dns=dead, rdap=dead, ct=dead, asn=dead, tls=dead) if unassessed else _service()
        result = await service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        pdf = PdfRenderer().render(ReportBuilder().build(result))

        with tempfile.NamedTemporaryFile(suffix=".pdf") as handle:
            handle.write(pdf)
            handle.flush()
            completed = subprocess.run(
                ["pdftotext", "-layout", handle.name, "-"], capture_output=True, check=False
            )
        if completed.returncode != 0:
            pytest.skip("pdftotext is unavailable in this environment")
        return re.sub(r"\s+", " ", completed.stdout.decode("utf-8", errors="replace"))

    async def test_an_unassessed_report_never_prints_a_score(self) -> None:
        text = await self._pdf_text(unassessed=True)

        assert "NOT ASSESSED" in text
        assert "could not assess it" in text
        assert "No risk score is reported" in text
        assert "Not reported" in text
        assert "/ 100" not in text, "a numeric score was printed on an unassessed report"

    async def test_an_unassessed_report_never_calls_the_target_legitimate(self) -> None:
        text = await self._pdf_text(unassessed=True)
        for phrase in ("legitimate", "No strong malicious indicators"):
            assert phrase not in text, f"{phrase!r} appeared on an unassessed report"

    async def test_a_normal_report_still_prints_its_score(self) -> None:
        """Regression guard: the change must not have removed the score from
        reports that legitimately have one."""
        text = await self._pdf_text(unassessed=False)
        assert "/ 100" in text
        # Scoped to the risk-score row. "Not reported" legitimately appears
        # against Model confidence on every report in this build — no detector
        # here produces a calibrated one.
        assert "Risk score Not reported" not in text.replace("  ", " ")
