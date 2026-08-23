from __future__ import annotations

import pytest

from domain.errors import InvalidUrlError, InvestigationNotFoundError
from domain.investigation.enums import Classification, ModelStatus, RiskCategory
from services.investigation.orchestrator import InvestigationService
from tests.conftest import LEGITIMATE_HOSTNAME, PHISHING_HOSTNAME


class TestInvestigate:
    async def test_returns_a_completed_result(self, investigation_service: InvestigationService) -> None:
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")

        assert result.domain == PHISHING_HOSTNAME
        assert result.url == f"https://{PHISHING_HOSTNAME}/login"
        assert result.model_status is ModelStatus.EXPERIMENTAL
        assert result.id.startswith("inv_")

    async def test_rejects_an_invalid_url_before_touching_the_pipeline(
        self, investigation_service: InvestigationService
    ) -> None:
        with pytest.raises(InvalidUrlError):
            await investigation_service.investigate("not a url")

    async def test_phishing_flavoured_domain_is_flagged_accordingly(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")

        # See tests/test_api_investigations.py for why this is a floor rather
        # than an exact tier.
        assert result.classification in {Classification.PHISHING, Classification.SUSPICIOUS}
        assert result.semantic_score > 65
        assert result.risk_category in (
            RiskCategory.SUSPICIOUS,
            RiskCategory.HIGH_RISK,
            RiskCategory.CRITICAL,
        )
        assert len(result.findings) > 0
        assert any(f.title == "Brand Impersonation Pattern" for f in result.findings)

    async def test_known_legitimate_domain_is_not_flagged(self, investigation_service: InvestigationService) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")

        assert result.classification == Classification.LEGITIMATE
        assert result.risk_category in (RiskCategory.LOW, RiskCategory.GUARDED)

    async def test_same_hostname_is_deterministic_across_runs(
        self, investigation_service: InvestigationService
    ) -> None:
        first = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        second = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")

        assert first.id != second.id  # each investigation still gets its own identity
        assert first.risk_score == second.risk_score
        assert first.classification == second.classification
        assert len(first.findings) == len(second.findings)

    async def test_result_fields_stay_internally_consistent(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")

        assert result.suspicious_neighbors_count <= result.related_domains_total
        assert result.related_domains_total == len(result.related_domains)
        subject_nodes = [n for n in result.infrastructure_graph.nodes if n.is_subject]
        assert len(subject_nodes) == 1
        assert subject_nodes[0].severity is not None


class TestGet:
    async def test_returns_a_previously_completed_investigation(
        self, investigation_service: InvestigationService
    ) -> None:
        created = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")

        fetched = await investigation_service.get(created.id)

        assert fetched == created

    async def test_unknown_id_raises_not_found(self, investigation_service: InvestigationService) -> None:
        with pytest.raises(InvestigationNotFoundError):
            await investigation_service.get("inv_does_not_exist")
