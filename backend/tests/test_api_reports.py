from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.main import app
from services.report import pdf_renderer as pdf_renderer_module

client = TestClient(app)

# Frontend-contract field names — same tripwire pattern as
# test_api_investigations.py's `_REQUIRED_TOP_LEVEL_FIELDS`.
_REQUIRED_REPORT_FIELDS = {
    "metadata",
    "executiveSummary",
    "assessment",
    "findings",
    "infrastructure",
    "technicalEvidence",
    "evidenceSources",
    "recommendation",
    "disclaimers",
}
_REQUIRED_METADATA_FIELDS = {
    "reportId",
    "investigationId",
    "generatedAt",
    "targetUrl",
    "domain",
    "verdict",
    "classification",
    "riskScore",
    "reportVersion",
}


def _create_investigation(url: str = "https://secure-paypal-verify-account.xyz/login") -> str:
    response = client.post("/api/v1/investigations", json={"url": url})
    assert response.status_code == 201
    result: str = response.json()["id"]
    return result


class TestGenerateReport:
    def test_returns_201_with_a_full_report(self) -> None:
        investigation_id = _create_investigation()

        response = client.post(f"/api/v1/investigations/{investigation_id}/reports")

        assert response.status_code == 201
        body = response.json()
        assert _REQUIRED_REPORT_FIELDS.issubset(body.keys())
        assert _REQUIRED_METADATA_FIELDS.issubset(body["metadata"].keys())
        assert body["metadata"]["investigationId"] == investigation_id
        assert body["metadata"]["reportVersion"] == "PhishScan Report v1.0"

    def test_findings_use_camelcase_wire_fields(self) -> None:
        investigation_id = _create_investigation()
        response = client.post(f"/api/v1/investigations/{investigation_id}/reports")
        body = response.json()

        assert len(body["findings"]) > 0
        for finding in body["findings"]:
            assert "whyItMatters" in finding
            assert "recommendation" in finding
            assert "evidenceCount" in finding
            assert finding["evidenceCount"] == len(finding["evidence"])

    def test_infrastructure_graph_uses_the_real_investigation_graph(self) -> None:
        inv_response = client.post(
            "/api/v1/investigations", json={"url": "https://secure-paypal-verify-account.xyz/login"}
        )
        investigation = inv_response.json()
        report_response = client.post(f"/api/v1/investigations/{investigation['id']}/reports")
        report = report_response.json()

        assert report["infrastructure"]["graph"]["nodes"] == investigation["infrastructureGraph"]["nodes"]
        assert report["infrastructure"]["graph"]["edges"] == investigation["infrastructureGraph"]["edges"]

    def test_404_for_a_nonexistent_investigation(self) -> None:
        response = client.post("/api/v1/investigations/inv_does_not_exist/reports")

        assert response.status_code == 404
        assert response.json()["error"]["code"] == "INVESTIGATION_NOT_FOUND"

    def test_report_id_does_not_leak_a_filesystem_path(self) -> None:
        """§23/§28: report ids must never look like or become a path."""
        investigation_id = _create_investigation()
        response = client.post(f"/api/v1/investigations/{investigation_id}/reports")

        report_id = response.json()["metadata"]["reportId"]
        assert "/" not in report_id
        assert ".." not in report_id


class TestGetAndListReports:
    def test_get_returns_the_same_report_that_was_generated(self) -> None:
        investigation_id = _create_investigation()
        generated = client.post(f"/api/v1/investigations/{investigation_id}/reports").json()

        fetched = client.get(f"/api/v1/reports/{generated['metadata']['reportId']}")

        assert fetched.status_code == 200
        assert fetched.json() == generated

    def test_get_404s_for_an_unknown_report_id(self) -> None:
        response = client.get("/api/v1/reports/report_does_not_exist")

        assert response.status_code == 404
        assert response.json()["error"]["code"] == "REPORT_NOT_FOUND"

    def test_path_traversal_like_report_id_just_404s(self) -> None:
        """No authorization model exists yet (deliberately, per this milestone's scope) — the
        safety property under test is narrower: an attacker-controlled id can never reach the
        filesystem or another report's data. A clean 404 demonstrates that; it is not itself
        an authorization boundary."""
        response = client.get("/api/v1/reports/..%2F..%2Fetc%2Fpasswd")

        assert response.status_code == 404

    def test_list_includes_a_newly_generated_report(self) -> None:
        investigation_id = _create_investigation()
        generated = client.post(f"/api/v1/investigations/{investigation_id}/reports").json()

        listing = client.get("/api/v1/reports")

        assert listing.status_code == 200
        report_ids = [r["reportId"] for r in listing.json()]
        assert generated["metadata"]["reportId"] in report_ids

    def test_list_items_are_the_compact_summary_shape(self) -> None:
        investigation_id = _create_investigation()
        client.post(f"/api/v1/investigations/{investigation_id}/reports")

        listing = client.get("/api/v1/reports").json()

        assert len(listing) > 0
        for item in listing:
            assert {"reportId", "investigationId", "domain", "verdict", "findingsCount", "generatedAt"}.issubset(
                item.keys()
            )
            assert "findings" not in item  # summary shape, not the full report
            assert "infrastructure" not in item


class TestDownloadReport:
    def test_returns_a_pdf_with_correct_headers(self) -> None:
        investigation_id = _create_investigation()
        generated = client.post(f"/api/v1/investigations/{investigation_id}/reports").json()
        report_id = generated["metadata"]["reportId"]

        response = client.get(f"/api/v1/reports/{report_id}/download")

        assert response.status_code == 200
        assert response.headers["content-type"] == "application/pdf"
        assert "attachment" in response.headers["content-disposition"]
        assert response.content.startswith(b"%PDF-")

    def test_filename_is_derived_safely_from_the_domain(self) -> None:
        investigation_id = _create_investigation()
        generated = client.post(f"/api/v1/investigations/{investigation_id}/reports").json()
        report_id = generated["metadata"]["reportId"]

        response = client.get(f"/api/v1/reports/{report_id}/download")

        disposition = response.headers["content-disposition"]
        assert "secure-paypal-verify-account.xyz" in disposition
        assert ".." not in disposition
        assert "/" not in disposition.split("filename=")[1]

    def test_404s_for_an_unknown_report_id(self) -> None:
        response = client.get("/api/v1/reports/report_does_not_exist/download")

        assert response.status_code == 404

    def test_content_disposition_is_exposed_across_origins(self) -> None:
        """Regression test: `Content-Disposition` isn't on the CORS response-header
        safelist. Without `expose_headers` on the CORS middleware, a real browser's
        `fetch` silently hides it from JS on a cross-origin request — the frontend's
        `HttpInvestigationService.downloadReport` would then fall back to a
        report-id-based filename instead of the real domain-based one. A bare
        TestClient call can't reproduce this (it doesn't enforce CORS), so this
        checks the header FastAPI's CORS middleware promises the browser instead."""
        investigation_id = _create_investigation()
        generated = client.post(f"/api/v1/investigations/{investigation_id}/reports").json()
        report_id = generated["metadata"]["reportId"]

        response = client.get(
            f"/api/v1/reports/{report_id}/download", headers={"Origin": "http://localhost:3000"}
        )

        assert "Content-Disposition" in response.headers.get("access-control-expose-headers", "")

    def test_pdf_generation_failure_returns_a_clean_500_not_a_stack_trace(self, monkeypatch: pytest.MonkeyPatch) -> None:
        investigation_id = _create_investigation()
        generated = client.post(f"/api/v1/investigations/{investigation_id}/reports").json()
        report_id = generated["metadata"]["reportId"]

        def _boom(self: object, report: object) -> bytes:
            raise RuntimeError("simulated rendering failure")

        monkeypatch.setattr(pdf_renderer_module.PdfRenderer, "render", _boom)

        response = client.get(f"/api/v1/reports/{report_id}/download")

        assert response.status_code == 500
        body = response.json()
        assert body["error"]["code"] == "REPORT_GENERATION_FAILED"
        assert "RuntimeError" not in response.text
        assert "simulated rendering failure" not in response.text
