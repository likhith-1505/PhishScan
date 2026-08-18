from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import app
from domain.infrastructure.enums import EdgeType, NodeType

client = TestClient(app)

# Frontend-contract field names that must be present, verbatim, on every
# investigation response — see `types/investigation.ts` in the frontend repo
# and `api/schemas/investigation.py` here. This test is the tripwire for an
# accidental camelCase/snake_case regression.
_REQUIRED_TOP_LEVEL_FIELDS = {
    "id",
    "url",
    "domain",
    "status",
    "classification",
    "riskCategory",
    "riskScore",
    "modelConfidence",
    "evidenceCoverage",
    "semanticScore",
    "graphSignal",
    "graphContextStrength",
    "submittedAt",
    "completedAt",
    "summary",
    "infrastructure",
    "findings",
    "semanticSignals",
    "infrastructureSignals",
    "reasons",
    "infrastructureGraph",
    "certificate",
    "dnsRecords",
    "relatedDomains",
    "relatedDomainsTotal",
    "suspiciousNeighborsCount",
    "isMock",
    "diagnostics",
}


class TestCreateInvestigation:
    def test_returns_201_with_a_full_result(self) -> None:
        response = client.post(
            "/api/v1/investigations", json={"url": "https://secure-paypal-verify-account.xyz/login"}
        )

        assert response.status_code == 201
        body = response.json()
        assert _REQUIRED_TOP_LEVEL_FIELDS.issubset(body.keys())
        assert body["isMock"] is True
        assert body["domain"] == "secure-paypal-verify-account.xyz"

    def test_findings_and_graph_use_the_documented_wire_vocabulary(self) -> None:
        response = client.post(
            "/api/v1/investigations", json={"url": "https://secure-paypal-verify-account.xyz/login"}
        )
        body = response.json()

        assert len(body["findings"]) > 0
        for finding in body["findings"]:
            assert finding["severity"] in {"low", "medium", "high", "critical"}
            assert "whyItMatters" in finding
            assert "recommendation" in finding

        node_types = {n["type"] for n in body["infrastructureGraph"]["nodes"]}
        assert node_types <= {"domain", "ip", "asn", "registrar", "nameserver", "tls_certificate"}

        edge_relations = {e["relation"] for e in body["infrastructureGraph"]["edges"]}
        assert edge_relations <= {
            "resolves_to",
            "announced_by",
            "registered_with",
            "delegated_to",
            "presents_cert",
            "shares_san",
            "structurally_identical_to",
        }

    def test_wire_node_and_edge_types_are_the_domain_enum_values_verbatim(self) -> None:
        """The contract test for the redesign's wire-format fix: no
        translation layer between `domain.infrastructure.enums.NodeType`/
        `EdgeType` and what the API actually serializes — see that module's
        docstring for why an earlier, lossy translation table was removed."""
        response = client.post(
            "/api/v1/investigations", json={"url": "https://secure-paypal-verify-account.xyz/login"}
        )
        body = response.json()

        valid_node_values = {member.value for member in NodeType}
        valid_edge_values = {member.value for member in EdgeType}

        for node in body["infrastructureGraph"]["nodes"]:
            assert node["type"] in valid_node_values
        for edge in body["infrastructureGraph"]["edges"]:
            assert edge["relation"] in valid_edge_values

    def test_rejects_an_invalid_url_with_the_error_envelope(self) -> None:
        response = client.post("/api/v1/investigations", json={"url": "not a url"})

        assert response.status_code == 400
        body = response.json()
        assert body["error"]["code"] == "INVALID_URL"
        assert "message" in body["error"]

    def test_rejects_a_missing_url_field_as_a_validation_error(self) -> None:
        response = client.post("/api/v1/investigations", json={})

        assert response.status_code == 422
        assert response.json()["error"]["code"] == "VALIDATION_ERROR"

    def test_legitimate_and_phishing_domains_are_distinguishable(self) -> None:
        phishing = client.post(
            "/api/v1/investigations", json={"url": "https://secure-paypal-verify-account.xyz/login"}
        ).json()
        legitimate = client.post("/api/v1/investigations", json={"url": "https://wikipedia.org"}).json()

        assert phishing["riskScore"] > legitimate["riskScore"]
        assert phishing["classification"] == "phishing"
        assert legitimate["classification"] == "legitimate"


class TestGetInvestigation:
    def test_returns_a_previously_created_investigation(self) -> None:
        created = client.post("/api/v1/investigations", json={"url": "https://example.com/login"}).json()

        response = client.get(f"/api/v1/investigations/{created['id']}")

        assert response.status_code == 200
        assert response.json()["id"] == created["id"]

    def test_unknown_id_returns_404_with_the_error_envelope(self) -> None:
        response = client.get("/api/v1/investigations/inv_does_not_exist")

        assert response.status_code == 404
        assert response.json()["error"]["code"] == "INVESTIGATION_NOT_FOUND"


class TestOpenApiSchema:
    def test_openapi_schema_is_served_and_documents_both_routes(self) -> None:
        response = client.get("/openapi.json")

        assert response.status_code == 200
        paths = response.json()["paths"]
        assert "/api/v1/investigations" in paths
        assert "/api/v1/investigations/{investigation_id}" in paths
        assert "/api/v1/health" in paths
