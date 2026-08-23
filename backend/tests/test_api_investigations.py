from __future__ import annotations

from datetime import UTC, datetime

from fastapi.testclient import TestClient

from app.dependencies import get_investigation_service
from app.main import app
from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.models import InfrastructureGraph, InfrastructureNode
from domain.investigation.diagnostics import InvestigationDiagnostics
from domain.investigation.enums import Classification, GraphContextStrength, RiskCategory
from domain.investigation.models import InvestigationResult
from tests.conftest import TEST_PROVENANCE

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
    # `modelConfidence` is deliberately absent from this set. It is omitted
    # from the response whenever no detector produced one, which is every
    # investigation in this build — the semantic and graph detectors are
    # deterministic rule sets with no calibrated confidence. It used to be
    # `60 + (hash(hostname) % 35)`, rendered in the UI as model confidence.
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
    "modelStatus",
    "enrichmentProvenance",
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
        # A statement about the detector, not about the data. The wire used to
        # carry `isMock: true` here, hardcoded, on a result produced by real
        # providers querying real infrastructure.
        assert body["modelStatus"] == "experimental"
        assert "isMock" not in body
        # No fabricated confidence reaches the wire.
        assert body.get("modelConfidence") is None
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
            "observed_in_ct",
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

    def test_graph_nodes_and_edges_expose_real_provenance(self) -> None:
        """§3/§4/§5 of the relationship-provenance milestone: every node/edge
        the API emits must carry its real evidence_source and first_seen —
        never fabricated, never silently dropped from the wire."""
        response = client.post(
            "/api/v1/investigations", json={"url": "https://secure-paypal-verify-account.xyz/login"}
        )
        body = response.json()
        graph = body["infrastructureGraph"]

        assert len(graph["nodes"]) > 0
        assert len(graph["edges"]) > 0

        valid_sources = {
            "dns",
            "rdap",
            "certificate_transparency",
            "live_tls",
            "asn",
            "target",
            "derived-from-observation",
        }
        for node in graph["nodes"]:
            assert "firstSeen" in node
            assert "evidenceSource" in node
            if node["evidenceSource"] is not None:
                assert node["evidenceSource"] in valid_sources
        for edge in graph["edges"]:
            assert "firstSeen" in edge
            assert "evidenceSource" in edge
            if edge["evidenceSource"] is not None:
                assert edge["evidenceSource"] in valid_sources

        subject = next(n for n in graph["nodes"] if n.get("isSubject"))
        assert subject["evidenceSource"] == "target"

        structurally_identical_edges = [
            e for e in graph["edges"] if e["relation"] == "structurally_identical_to"
        ]
        for edge in structurally_identical_edges:
            # The one concrete OBSERVED-vs-DERIVED distinction in the wire
            # contract: this relationship is never reported by a single
            # provider directly.
            assert edge["evidenceSource"] == "derived-from-observation"

    def test_certificate_nodes_expose_real_certificate_evidence(self) -> None:
        """The Relationship Inspector's Evidence section (Certificate ID /
        Issuer / SAN count) reads these fields directly — never fabricated,
        never present on a node type that doesn't carry real certificate
        evidence."""
        response = client.post(
            "/api/v1/investigations", json={"url": "https://secure-paypal-verify-account.xyz/login"}
        )
        graph = response.json()["infrastructureGraph"]

        certificate_nodes = [n for n in graph["nodes"] if n["type"] == "tls_certificate"]
        assert len(certificate_nodes) > 0
        for node in certificate_nodes:
            # `label` is already the certificate's issuer for this node type.
            assert node["label"]
            san_count = node.get("sanCount")
            if san_count is not None:
                assert san_count >= 0

        # `response_model_exclude_none=True` drops absent fields entirely
        # rather than serializing `null`, so a non-certificate node simply
        # never carries these keys.
        non_certificate_nodes = [n for n in graph["nodes"] if n["type"] != "tls_certificate"]
        for node in non_certificate_nodes:
            assert node.get("sanCount") is None
            assert node.get("certificateId") is None

    def test_evidence_items_expose_the_traceability_chain_on_the_wire(self) -> None:
        """Finding -> Evidence -> entity/relationship -> source -> timestamp,
        all the way through the wire contract, not just the domain model."""
        response = client.post(
            "/api/v1/investigations", json={"url": "https://secure-paypal-verify-account.xyz/login"}
        )
        body = response.json()
        node_ids = {n["id"] for n in body["infrastructureGraph"]["nodes"]}
        edge_ids = {e["id"] for e in body["infrastructureGraph"]["edges"]}

        all_evidence = [e for f in body["findings"] for e in f["evidence"]]
        assert len(all_evidence) > 0
        for evidence in all_evidence:
            assert "id" in evidence and evidence["id"]
            if evidence.get("entityId") is not None:
                assert evidence["entityId"] in node_ids
            if evidence.get("relationshipId") is not None:
                assert evidence["relationshipId"] in edge_ids

        related_domain_evidence = next(e for e in all_evidence if e["type"] == "related_domain")
        assert related_domain_evidence["source"] == "derived-from-observation"
        assert "entityId" in related_domain_evidence
        assert "relationshipId" in related_domain_evidence
        assert "observedAt" in related_domain_evidence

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
        legitimate = client.post(
            "/api/v1/investigations", json={"url": "https://wikipedia.org"}
        ).json()

        assert phishing["riskScore"] > legitimate["riskScore"]
        # `suspicious` or worse, not an exact tier. The tier this used to pin
        # depended on two fabricated inputs that the detection audit removed: a
        # hashed "domain age" feeding the semantic score, and every
        # certificate-SAN sibling being labelled SUSPICIOUS. Asserting the
        # separation is the property worth protecting; asserting the exact
        # bucket re-encoded the fabrication.
        assert phishing["classification"] in {"phishing", "suspicious"}
        assert legitimate["classification"] == "legitimate"
        # The semantic signal, which is what actually distinguishes these two,
        # must separate them decisively.
        assert phishing["semanticScore"] - legitimate["semanticScore"] > 40
        assert legitimate["classification"] == "legitimate"


class TestGetInvestigation:
    def test_returns_a_previously_created_investigation(self) -> None:
        created = client.post(
            "/api/v1/investigations", json={"url": "https://example.com/login"}
        ).json()

        response = client.get(f"/api/v1/investigations/{created['id']}")

        assert response.status_code == 200
        assert response.json()["id"] == created["id"]

    def test_unknown_id_returns_404_with_the_error_envelope(self) -> None:
        response = client.get("/api/v1/investigations/inv_does_not_exist")

        assert response.status_code == 404
        assert response.json()["error"]["code"] == "INVESTIGATION_NOT_FOUND"


class TestCompareInvestigations:
    def test_same_domain_investigations_compare_with_the_documented_wire_shape(self) -> None:
        a = client.post("/api/v1/investigations", json={"url": "https://example.com"}).json()
        b = client.post("/api/v1/investigations", json={"url": "https://example.com"}).json()

        response = client.get(f"/api/v1/investigations/{a['id']}/compare/{b['id']}")

        assert response.status_code == 200
        body = response.json()
        assert {
            "targetDomain",
            "earlierInvestigationId",
            "earlierSubmittedAt",
            "laterInvestigationId",
            "laterSubmittedAt",
            "addedNodes",
            "removedNodes",
            "unchangedNodeCount",
            "addedEdges",
            "removedEdges",
            "unchangedEdgeCount",
        }.issubset(body.keys())
        assert body["targetDomain"] == "example.com"
        assert {body["earlierInvestigationId"], body["laterInvestigationId"]} == {a["id"], b["id"]}

    def test_identical_infrastructure_shows_no_observed_changes(self) -> None:
        a = client.post("/api/v1/investigations", json={"url": "https://example.com"}).json()
        b = client.post("/api/v1/investigations", json={"url": "https://example.com"}).json()

        response = client.get(f"/api/v1/investigations/{a['id']}/compare/{b['id']}")

        body = response.json()
        # The mock providers are deterministic per hostname, so two
        # investigations of the same domain observe identical infrastructure.
        assert body["addedNodes"] == []
        assert body["removedNodes"] == []
        assert body["addedEdges"] == []
        assert body["removedEdges"] == []
        assert body["unchangedNodeCount"] > 0
        assert body["unchangedEdgeCount"] > 0

    def test_different_domains_return_400_with_the_exact_message(self) -> None:
        a = client.post("/api/v1/investigations", json={"url": "https://example.com"}).json()
        b = client.post("/api/v1/investigations", json={"url": "https://example.org"}).json()

        response = client.get(f"/api/v1/investigations/{a['id']}/compare/{b['id']}")

        assert response.status_code == 400
        error = response.json()["error"]
        assert error["code"] == "TARGET_MISMATCH"
        assert error["message"] == "Investigation comparison is only available for the same target."

    def test_unknown_investigation_id_returns_404(self) -> None:
        a = client.post("/api/v1/investigations", json={"url": "https://example.com"}).json()

        response = client.get(f"/api/v1/investigations/{a['id']}/compare/inv_does_not_exist")

        assert response.status_code == 404
        assert response.json()["error"]["code"] == "INVESTIGATION_NOT_FOUND"

    def test_both_investigation_ids_unknown_returns_404(self) -> None:
        response = client.get("/api/v1/investigations/inv_nope_a/compare/inv_nope_b")

        assert response.status_code == 404
        assert response.json()["error"]["code"] == "INVESTIGATION_NOT_FOUND"

    def test_a_genuinely_absent_timestamp_is_omitted_not_serialized_as_null(self) -> None:
        """Regression test: a node/edge with a `None` field (e.g. `last_seen`
        not available) inside `addedNodes`/`addedEdges` must be OMITTED from
        the JSON body — matching every other route's
        `response_model_exclude_none=True` convention — not serialized as an
        explicit `null`. A real end-to-end run against real infrastructure
        caught this: the frontend's Zod schema declares these fields
        `.optional()` (absent-or-string), not `.nullable()`, so a literal
        `null` fails contract validation and the whole comparison page falls
        back to an error state."""

        class _FakeInvestigationService:
            async def get(self, investigation_id: str) -> object:
                earlier_nodes = [
                    InfrastructureNode(provenance=TEST_PROVENANCE, 
                        id="domain:example.com", type=NodeType.DOMAIN, label="example.com"
                    ),
                    InfrastructureNode(provenance=TEST_PROVENANCE, 
                        id="ip:1.1.1.1", type=NodeType.IP, label="1.1.1.1", evidence_source="dns"
                    ),
                ]
                later_nodes = [
                    InfrastructureNode(provenance=TEST_PROVENANCE, 
                        id="domain:example.com", type=NodeType.DOMAIN, label="example.com"
                    ),
                    # `last_seen` genuinely absent — the exact shape that triggered the bug.
                    InfrastructureNode(provenance=TEST_PROVENANCE, 
                        id="ip:2.2.2.2", type=NodeType.IP, label="2.2.2.2", evidence_source="dns"
                    ),
                ]
                graph = InfrastructureGraph(
                    nodes=earlier_nodes if investigation_id == "inv_earlier" else later_nodes,
                    edges=[],
                )
                submitted_at = (
                    datetime(2026, 1, 1, tzinfo=UTC)
                    if investigation_id == "inv_earlier"
                    else datetime(2026, 2, 1, tzinfo=UTC)
                )
                return InvestigationResult(
                    id=investigation_id,
                    url="https://example.com",
                    domain="example.com",
                    status="completed",
                    classification=Classification.LEGITIMATE,
                    risk_category=RiskCategory.LOW,
                    risk_score=5,
                    model_confidence=80,
                    evidence_coverage=100,
                    semantic_score=0,
                    graph_signal=10,
                    graph_context_strength=GraphContextStrength.MODERATE,
                    submitted_at=submitted_at,
                    completed_at=submitted_at,
                    summary="test",
                    infrastructure={},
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

        app.dependency_overrides[get_investigation_service] = lambda: _FakeInvestigationService()
        try:
            response = client.get("/api/v1/investigations/inv_earlier/compare/inv_later")
        finally:
            app.dependency_overrides.pop(get_investigation_service, None)

        assert response.status_code == 200
        added_node = response.json()["addedNodes"][0]
        assert added_node["id"] == "ip:2.2.2.2"
        assert "lastSeen" not in added_node
        assert "firstSeen" not in added_node


class TestOpenApiSchema:
    def test_openapi_schema_is_served_and_documents_both_routes(self) -> None:
        response = client.get("/openapi.json")

        assert response.status_code == 200
        paths = response.json()["paths"]
        assert "/api/v1/investigations" in paths
        assert "/api/v1/investigations/{investigation_id}" in paths
        assert "/api/v1/investigations/{investigation_id}/compare/{other_id}" in paths
        assert "/api/v1/health" in paths
