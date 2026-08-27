"""Regression tests for the credibility audit ("stop the UI from overclaiming").

Every corrected user-visible statement is pinned here so a future edit that
reintroduces the overclaim fails a test rather than a screenshot review.

The theme: a LOW verdict must read as *"the current heuristics found no
adverse signal"*, never as *"this site is verified legitimate / safe"*. The
distinction the audit draws — NO SUSPICIOUS SIGNAL FOUND vs PROVEN LOW RISK —
has to survive into the summary line and the report.
"""

from __future__ import annotations

import pytest

from domain.investigation.enums import Classification, RiskCategory
from services.investigation.orchestrator import InvestigationService
from services.report.builder import ReportBuilder
from tests.conftest import LEGITIMATE_HOSTNAME, PHISHING_HOSTNAME


class TestLowVerdictSummaryLine:
    async def test_does_not_claim_the_site_was_examined_and_found_clean(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        assert result.risk_category is RiskCategory.LOW

        summary = result.summary.lower()
        # The old wording implied a comprehensive, cleared assessment.
        assert "not associated with meaningful" not in summary
        assert "risk indicators at the time of analysis" not in summary

    async def test_frames_the_result_as_an_absence_of_signal_not_a_verification(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        summary = result.summary.lower()

        assert "heuristic" in summary  # scoped to the rules that ran
        assert "absence of signal" in summary
        assert "not a verified all-clear" in summary
        # Never an unqualified safety claim.
        for forbidden in ("is safe", "is legitimate", "verified safe", "no risk"):
            assert forbidden not in summary

    async def test_an_adverse_verdict_summary_is_unchanged_and_still_direct(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        assert result.risk_category not in (RiskCategory.LOW, RiskCategory.UNASSESSED)
        # The audit is explicit: do not make the system uselessly cautious.
        # An adverse verdict still says so plainly, and never borrows the
        # clean-verdict hedging.
        assert PHISHING_HOSTNAME in result.summary
        assert "absence of signal" not in result.summary.lower()
        assert "did not match any of" not in result.summary


class TestReportNarrativeClassificationClause:
    async def test_a_low_verdict_report_never_says_classified_as_legitimate(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        assert result.classification is Classification.LEGITIMATE

        narrative = ReportBuilder().build(result).executive_summary.narrative.lower()
        assert "classified as legitimate" not in narrative
        assert "classified as" not in narrative  # no classification clause at all for a clean verdict
        # It still names the risk band and the score.
        assert "low risk" in narrative
        assert f"{result.risk_score:.0f}/100" in narrative

    async def test_an_adverse_verdict_report_keeps_its_classification_clause(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        assert result.classification in (Classification.PHISHING, Classification.SUSPICIOUS)

        narrative = ReportBuilder().build(result).executive_summary.narrative.lower()
        assert f"classified as {result.classification.value}" in narrative


class TestNoCorroboratingFindingIsNotFramedAsRisk:
    async def test_the_absence_finding_carries_the_not_a_guarantee_caveat(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        absence = next(
            (f for f in result.findings if f.title in ("No Corroborating Findings", "Shared Certificate Domain Cluster")),
            None,
        )
        assert absence is not None
        if absence.title == "No Corroborating Findings":
            assert "not a guarantee of safety" in absence.why_it_matters
            # Every real domain in this build has partial coverage (CT is
            # frequently unavailable); the caveat must acknowledge that.
            assert absence.severity.value == "low"

    async def test_reasons_derived_from_a_clean_investigation_are_all_low_severity(
        self, investigation_service: InvestigationService
    ) -> None:
        """The frontend keys 'Why it was flagged' vs 'Checks performed' off
        whether any reason is Suspicious-or-worse; a clean domain must
        produce only Info/Low reasons so it renders as the latter."""
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        assert result.risk_category is RiskCategory.LOW
        assert all(r.severity.value in ("info", "low") for r in result.reasons)


@pytest.mark.parametrize("hostname", [LEGITIMATE_HOSTNAME, "example.com", "github.com"])
class TestCleanDomainsNeverGetASafetyClaim:
    async def test_summary_stays_within_evidence(
        self, investigation_service: InvestigationService, hostname: str
    ) -> None:
        result = await investigation_service.investigate(f"https://{hostname}")
        text = result.summary.lower()
        # Unqualified positive claims. "not a verified all-clear" is a
        # disclaimer and stays; these are assertions and must not appear.
        for forbidden in (
            "is safe",
            "safe to browse",
            "is a legitimate",
            "legitimate site",
            "is trustworthy",
            "confirmed legitimate",
            "no risk",
        ):
            assert forbidden not in text
