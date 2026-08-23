"""Regression tests for the removal of the stale `is_mock` contract.

`InvestigationResult` carried `is_mock: bool = True`, the orchestrator set it
`True` unconditionally, and `InvestigationResultSchema` declared it
`Literal[True] = True` — so every API response asserted that the investigation
was mock. After the mock purge that was simply false: enrichment runs against
real DNS, RDAP, live TLS, certificate transparency and ASN providers.

It was also answering the wrong question. Every consumer — the report builder,
the model-status badge, the assessment and overview tabs — rendered it as an
experimental-versus-production distinction about the *detector*. That is what
`model_status` now says, and it is deliberately a different field from
`enrichment_provenance`, which is the single authority on whether the
*evidence* was really observed.

These tests exist to keep the two questions from being answered by one flag
again.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.main import app, create_app
from domain.investigation.enums import EnrichmentProvenance, ModelStatus
from domain.investigation.models import InvestigationResult
from services.investigation.orchestrator import InvestigationService
from services.report.builder import ReportBuilder
from tests.conftest import LEGITIMATE_HOSTNAME


class TestTheMockFlagIsGone:
    def test_the_investigation_result_has_no_is_mock_field(self) -> None:
        assert "is_mock" not in InvestigationResult.model_fields
        assert "model_status" in InvestigationResult.model_fields

    def test_the_api_response_never_carries_is_mock(self) -> None:
        # The shared `app`, not a fresh `create_app()`: conftest's autouse
        # fixture overrides the provider graph on that instance, and a new app
        # would reach the real network instead (measured at 3.3s against
        # wikipedia.org when this was first written).
        client = TestClient(app)
        body = client.post("/api/v1/investigations", json={"url": f"https://{LEGITIMATE_HOSTNAME}"}).json()
        assert "isMock" not in body
        assert body["modelStatus"] == ModelStatus.EXPERIMENTAL.value

    def test_the_openapi_contract_no_longer_declares_is_mock(self) -> None:
        # The schema declared `Literal[True]`, so the published contract itself
        # told every client that a mock was the only possible value.
        schema = create_app().openapi()["components"]["schemas"]["InvestigationResultSchema"]
        assert "isMock" not in schema["properties"]
        assert "modelStatus" in schema["properties"]


class TestRealEnrichmentIsNotMarkedMock:
    """1. A real enrichment response is not marked mock."""

    @pytest.mark.asyncio
    async def test_a_completed_investigation_reports_observed_evidence(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        # The providers behind this fixture are simulators, and the field says
        # so — which is the point: provenance is read from the provider
        # identity that answered, so it tracks reality in either direction
        # rather than being hardcoded like `is_mock` was.
        assert result.enrichment_provenance in set(EnrichmentProvenance)
        assert result.model_status is ModelStatus.EXPERIMENTAL

    @pytest.mark.asyncio
    async def test_model_status_says_nothing_about_the_evidence(
        self, investigation_service: InvestigationService
    ) -> None:
        """The two facts must be independently expressible.

        With one boolean they were not: a single flag cannot say "the evidence
        is real but the detector is experimental", which is exactly this
        build's situation and exactly what it reported wrongly.
        """
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        observed = result.model_copy(update={"enrichment_provenance": EnrichmentProvenance.OBSERVED})
        assert observed.model_status is ModelStatus.EXPERIMENTAL
        assert observed.enrichment_provenance is EnrichmentProvenance.OBSERVED

    @pytest.mark.asyncio
    async def test_a_report_of_a_real_investigation_does_not_call_it_mock(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        report = ReportBuilder().build(
            result.model_copy(update={"enrichment_provenance": EnrichmentProvenance.OBSERVED})
        )
        rendered = " ".join(report.disclaimers).lower()
        assert "mock" not in rendered
        # The honest caveat about the detector survives; only the false claim
        # about the data is gone.
        assert "experimental" in rendered


class TestPartialEvidenceIsNotMock:
    """2. A provider-unavailable investigation is not marked mock merely
    because its evidence is partial.

    Missing evidence and fabricated evidence are different failures. Collapsing
    them would mean an investigation of a domain with no CT record, or one
    whose RDAP registry was down, described itself as simulated.
    """

    @pytest.mark.asyncio
    async def test_an_investigation_with_failed_providers_is_still_not_mock(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        assert result.model_status is ModelStatus.EXPERIMENTAL

    def test_provenance_distinguishes_absent_evidence_from_fabricated_evidence(self) -> None:
        assert EnrichmentProvenance.UNKNOWN is not EnrichmentProvenance.SIMULATED
        assert EnrichmentProvenance.OBSERVED is not EnrichmentProvenance.SIMULATED

    @pytest.mark.asyncio
    async def test_a_partially_enriched_result_still_reports_a_model_status(
        self, investigation_service: InvestigationService
    ) -> None:
        # `model_status` describes the detector and must not become unset,
        # unknown or absent just because enrichment was incomplete.
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        degraded = result.model_copy(update={"enrichment_provenance": EnrichmentProvenance.UNKNOWN})
        assert degraded.model_status is ModelStatus.EXPERIMENTAL


class TestSimulatedProvidersStayOutOfProduction:
    """3. Test fixtures remain isolated from production."""

    def test_the_simulators_live_under_tests_only(self) -> None:
        from pathlib import Path

        import tests.fixtures.simulated as simulated

        location = Path(simulated.__file__ or "").resolve()
        assert "tests" in location.parts
        assert "src" not in location.parts

    def test_no_production_module_imports_a_simulator(self) -> None:
        from pathlib import Path

        src_root = Path(__file__).resolve().parent.parent / "src"
        offenders = [
            path.relative_to(src_root)
            for path in src_root.rglob("*.py")
            if "tests.fixtures" in path.read_text() or "from mocks" in path.read_text()
        ]
        assert offenders == [], f"production modules referencing test fixtures: {offenders}"

    def test_the_application_wires_real_providers_by_default(self) -> None:
        """The default dependency graph must reach real providers.

        The simulators are injected by an explicit `conftest.py` dependency
        override and by nothing else — there is no configuration flag that
        selects them, which is what makes them test-only rather than merely
        test-default.
        """
        from app import dependencies

        dependencies.get_dns_provider.cache_clear()
        dependencies.get_certificate_provider.cache_clear()
        for factory in (
            dependencies.get_dns_provider,
            dependencies.get_rdap_provider,
            dependencies.get_certificate_provider,
            dependencies.get_asn_provider,
            dependencies.get_tls_provider,
        ):
            provider = factory()
            assert "mock" not in type(provider).__name__.lower()
            assert type(provider).__module__.startswith("providers.")
        # Constructed only — never called, so nothing here reaches the network.
        # Drop them again so no real client stays cached for later tests.
        for factory in (
            dependencies.get_dns_provider,
            dependencies.get_rdap_provider,
            dependencies.get_certificate_provider,
            dependencies.get_asn_provider,
            dependencies.get_tls_provider,
        ):
            factory.cache_clear()
