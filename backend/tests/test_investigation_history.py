from __future__ import annotations

import asyncio
from datetime import UTC, datetime

from fastapi.testclient import TestClient

from app.dependencies import get_investigation_service
from app.main import app
from domain.investigation.enums import InvestigationStatus
from domain.investigation.models import Investigation
from domain.investigation.url import NormalizedUrl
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

client = TestClient(app)


def _url(hostname: str) -> NormalizedUrl:
    return NormalizedUrl(
        original=f"https://{hostname}",
        scheme="https",
        hostname=hostname,
        port=None,
        path="",
        query=None,
        canonical=f"https://{hostname}",
    )


class TestInMemoryInvestigationRepositoryListing:
    """Repository-level behavior — see test_investigation_orchestration.py for pipeline-level tests."""

    async def test_list_is_empty_initially(self) -> None:
        repo = InMemoryInvestigationRepository()
        assert await repo.list() == []

    async def test_list_returns_most_recently_created_first(self) -> None:
        repo = InMemoryInvestigationRepository()
        for i in range(3):
            await repo.create(
                Investigation(
                    id=f"inv_{i}",
                    target_url=_url(f"example{i}.com"),
                    created_at=datetime(2026, 1, 1, tzinfo=UTC),
                    status=InvestigationStatus.RUNNING,
                )
            )

        listed = await repo.list()

        assert [i.id for i in listed] == ["inv_2", "inv_1", "inv_0"]

    async def test_update_does_not_duplicate_the_listing(self) -> None:
        repo = InMemoryInvestigationRepository()
        tracking = Investigation(
            id="inv_1", target_url=_url("example.com"), created_at=datetime(2026, 1, 1, tzinfo=UTC),
            status=InvestigationStatus.RUNNING,
        )
        await repo.create(tracking)
        await repo.update(tracking.with_failure("boom", completed_at=datetime(2026, 1, 1, tzinfo=UTC)))

        listed = await repo.list()

        assert len(listed) == 1
        assert listed[0].status == InvestigationStatus.FAILED


class TestInvestigationServiceHistory:
    async def test_list_investigations_reflects_the_repository(
        self, investigation_service: InvestigationService
    ) -> None:
        await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")

        listed = await investigation_service.list_investigations()

        assert len(listed) == 2
        # Most recent first.
        assert listed[0].target_url.hostname == LEGITIMATE_HOSTNAME
        assert listed[1].target_url.hostname == PHISHING_HOSTNAME

    async def test_reinvestigating_the_same_hostname_creates_a_second_history_entry(
        self, investigation_service: InvestigationService
    ) -> None:
        """§21: re-investigate must never overwrite a previous investigation."""
        first = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        second = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")

        listed = await investigation_service.list_investigations()

        assert first.id != second.id
        ids = {i.id for i in listed}
        assert {first.id, second.id}.issubset(ids)
        assert len(listed) == 2


class TestHistoryApi:
    def test_list_endpoint_returns_investigations_most_recent_first(self) -> None:
        first = client.post("/api/v1/investigations", json={"url": f"https://{PHISHING_HOSTNAME}/login"}).json()
        second = client.post("/api/v1/investigations", json={"url": f"https://{LEGITIMATE_HOSTNAME}"}).json()

        listing = client.get("/api/v1/investigations")

        assert listing.status_code == 200
        ids = [item["id"] for item in listing.json()]
        assert ids.index(second["id"]) < ids.index(first["id"])

    def test_list_items_are_the_compact_shape_with_no_graph_or_findings_payload(self) -> None:
        client.post("/api/v1/investigations", json={"url": f"https://{PHISHING_HOSTNAME}/login"})

        listing = client.get("/api/v1/investigations").json()

        assert len(listing) > 0
        for item in listing:
            # Always present: identity, status, and the counts that exist
            # regardless of outcome.
            assert {"id", "targetUrl", "targetDomain", "status", "findingCount", "createdAt"}.issubset(item.keys())
            # `verdict`/`riskScore` are result-derived, so they are present
            # exactly when there is a result — a queued/running/failed record
            # omits them rather than nulling them. (Other tests in this suite
            # legitimately leave a FAILED record in the shared repository —
            # see test_api_errors.py — so the listing really does contain
            # both shapes here.)
            if item["status"] == InvestigationStatus.COMPLETED.value:
                assert {"verdict", "riskScore"}.issubset(item.keys())
            else:
                assert "verdict" not in item
                assert "riskScore" not in item
            assert "infrastructureGraph" not in item
            assert "findings" not in item
            assert "infrastructure" not in item

    def test_list_item_verdict_and_finding_count_match_the_full_result(self) -> None:
        full = client.post("/api/v1/investigations", json={"url": f"https://{PHISHING_HOSTNAME}/login"}).json()

        listing = client.get("/api/v1/investigations").json()
        item = next(i for i in listing if i["id"] == full["id"])

        assert item["verdict"] == full["riskCategory"]
        assert item["riskScore"] == full["riskScore"]
        assert item["findingCount"] == len(full["findings"])
        assert item["targetDomain"] == full["domain"]

    def test_get_by_id_still_works_after_listing(self) -> None:
        created = client.post("/api/v1/investigations", json={"url": f"https://{LEGITIMATE_HOSTNAME}"}).json()

        fetched = client.get(f"/api/v1/investigations/{created['id']}")

        assert fetched.status_code == 200
        assert fetched.json()["id"] == created["id"]

    def test_missing_investigation_still_404s(self) -> None:
        response = client.get("/api/v1/investigations/inv_does_not_exist")

        assert response.status_code == 404
        assert response.json()["error"]["code"] == "INVESTIGATION_NOT_FOUND"

    def test_a_record_without_a_result_omits_verdict_and_score_rather_than_nulling_them(self) -> None:
        """Regression: the list route was the only investigation route without
        `response_model_exclude_none`, so a queued/running/failed record
        serialized `"verdict": null, "riskScore": null`. The frontend contract
        (`investigationListItemSchema`) has both as `.optional()`, which
        rejects an explicit null — and because the whole array is parsed at
        once, one failed investigation blanked out the *entire* history list.
        """
        repository = InMemoryInvestigationRepository()
        tracking = Investigation(
            id="inv_failed_regression",
            target_url=_url(LEGITIMATE_HOSTNAME),
            created_at=datetime.now(UTC),
            status=InvestigationStatus.RUNNING,
        )

        async def _seed() -> None:
            await repository.create(tracking)
            await repository.update(tracking.with_failure("boom", completed_at=datetime.now(UTC)))

        asyncio.run(_seed())

        service = InvestigationService(
            enrichment_service=EnrichmentService(
                dns_provider=MockDnsProvider(),
                rdap_provider=MockRdapProvider(),
                certificate_provider=MockCertificateTransparencyProvider(),
                asn_provider=MockAsnProvider(),
                tls_provider=MockTlsCertificateProvider(),
            ),
            graph_builder=GraphBuilder(),
            graph_context_calculator=GraphContextCalculator(),
            semantic_detector=LexicalSemanticDetector(),
            graph_detector=StructuralGraphDetector(),
            fusion_detector=WeightedFusion(),
            finding_engine=FindingEngine(),
            repository=repository,
        )
        app.dependency_overrides[get_investigation_service] = lambda: service
        try:
            listing = client.get("/api/v1/investigations")
        finally:
            app.dependency_overrides.pop(get_investigation_service, None)

        assert listing.status_code == 200
        item = next(i for i in listing.json() if i["id"] == "inv_failed_regression")
        assert item["status"] == "failed"
        # Absent, not null — the two are not interchangeable to the client.
        assert "verdict" not in item
        assert "riskScore" not in item


class TestDiagnostics:
    def test_diagnostics_reflect_real_measured_provider_calls(self) -> None:
        response = client.post("/api/v1/investigations", json={"url": f"https://{PHISHING_HOSTNAME}/login"})
        body = response.json()

        diagnostics = body["diagnostics"]
        provider_names = {p["provider"] for p in diagnostics["providers"]}
        assert provider_names == {"dns", "rdap", "certificate_transparency", "live_tls", "asn"}
        for provider in diagnostics["providers"]:
            assert provider["durationMs"] >= 0
            assert isinstance(provider["success"], bool)
        assert diagnostics["graphConstructionDurationMs"] >= 0
        assert diagnostics["totalDurationMs"] >= 0
        assert diagnostics["graphNodeCount"] == len(body["infrastructureGraph"]["nodes"])
        assert diagnostics["graphEdgeCount"] == len(body["infrastructureGraph"]["edges"])

    def test_model_latency_is_honestly_not_deployed(self) -> None:
        """§17/§19: no real detection model is wired in yet — this must never claim a real latency."""
        response = client.post("/api/v1/investigations", json={"url": f"https://{LEGITIMATE_HOSTNAME}"})

        assert response.json()["diagnostics"]["modelLatencyStatus"] == "not_deployed"

    def test_total_duration_is_at_least_the_sum_of_provider_durations_running_serially_is_not_assumed(self) -> None:
        """Providers run concurrently (see EnrichmentService.enrich), so total duration is not a
        simple sum — this only asserts the numbers are self-consistent, not sequential."""
        response = client.post("/api/v1/investigations", json={"url": f"https://{PHISHING_HOSTNAME}/login"})
        diagnostics = response.json()["diagnostics"]

        assert diagnostics["totalDurationMs"] >= diagnostics["graphConstructionDurationMs"]
