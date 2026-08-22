from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.dependencies import (
    get_asn_provider,
    get_certificate_provider,
    get_dns_provider,
    get_finding_engine,
    get_fusion_detector,
    get_graph_builder,
    get_graph_context_calculator,
    get_graph_detector,
    get_investigation_repository,
    get_investigation_service,
    get_rdap_provider,
    get_tls_provider,
)
from app.main import app
from domain.investigation.url import NormalizedUrl
from services.detection.semantic import SemanticDetector
from services.enrichment.service import EnrichmentService
from services.investigation.orchestrator import InvestigationService

client = TestClient(app)


class _BrokenSemanticDetector(SemanticDetector):
    """Stands in for an unexpected bug deep in the pipeline (a provider or
    detector raising something other than a domain error) — the internal
    message here must never reach the API response."""

    async def predict(self, url: NormalizedUrl) -> object:
        raise RuntimeError("internal detail: /home/arc/app/secrets.py credential=hunter2")


@pytest.fixture
def _broken_investigation_service() -> InvestigationService:
    return InvestigationService(
        enrichment_service=EnrichmentService(
            dns_provider=get_dns_provider(),
            rdap_provider=get_rdap_provider(),
            certificate_provider=get_certificate_provider(),
            asn_provider=get_asn_provider(),
            tls_provider=get_tls_provider(),
        ),
        graph_builder=get_graph_builder(),
        graph_context_calculator=get_graph_context_calculator(),
        semantic_detector=_BrokenSemanticDetector(),
        graph_detector=get_graph_detector(),
        fusion_detector=get_fusion_detector(),
        finding_engine=get_finding_engine(),
        repository=get_investigation_repository(),
    )


class TestErrorEnvelope:
    def test_every_error_response_matches_the_envelope_shape(self) -> None:
        response = client.post("/api/v1/investigations", json={"url": "javascript:alert(1)"})

        body = response.json()
        assert set(body.keys()) == {"error"}
        assert set(body["error"].keys()) == {"code", "message"}
        assert isinstance(body["error"]["code"], str)
        assert isinstance(body["error"]["message"], str)

    def test_malformed_json_body_does_not_leak_a_traceback(self) -> None:
        response = client.post(
            "/api/v1/investigations", content=b"{not valid json", headers={"content-type": "application/json"}
        )

        assert response.status_code == 422
        body = response.json()
        assert "Traceback" not in response.text
        assert "error" in body

    def test_error_messages_never_contain_a_file_path(self) -> None:
        response = client.post("/api/v1/investigations", json={"url": ""})

        assert ".py" not in response.text
        assert "/home/" not in response.text


class TestUnexpectedPipelineFailure:
    """Regression test: an unexpected exception deep in the pipeline (a
    provider or detector bug, not a domain error) must never have its raw
    message echoed back to the API caller — see
    services/investigation/orchestrator.py's exception handling."""

    def test_internal_exception_details_never_reach_the_response(
        self, _broken_investigation_service: InvestigationService
    ) -> None:
        app.dependency_overrides[get_investigation_service] = lambda: _broken_investigation_service
        try:
            response = client.post("/api/v1/investigations", json={"url": "https://example.com"})
        finally:
            app.dependency_overrides.pop(get_investigation_service, None)

        assert response.status_code == 500
        body = response.json()
        assert body["error"]["code"] == "INVESTIGATION_FAILED"
        assert "hunter2" not in response.text
        assert "secrets.py" not in response.text
        assert "credential" not in response.text
