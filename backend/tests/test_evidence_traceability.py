"""Tests for the Evidence & Assessment Center's traceability chain:

    Finding -> Evidence -> Graph entity/relationship -> Source -> Timestamp

`FindingEngine` is the only place `Evidence` gets constructed, so these
tests exercise it through the real (mock-provider) investigation pipeline
rather than re-deriving expectations by hand — the same discipline
`test_report_builder.py` already uses.
"""

from __future__ import annotations

from datetime import datetime

from domain.findings.models import Evidence
from services.investigation.orchestrator import InvestigationService
from services.report.builder import ReportBuilder
from tests.conftest import PHISHING_HOSTNAME

# The one canonical vocabulary evidence sources must draw from — see
# domain/findings/models.py's `Evidence.source` doc comment.
_VALID_EVIDENCE_SOURCES = {
    "dns",
    "rdap",
    "certificate_transparency",
    "live_tls",
    "asn",
    "target",
    "derived-from-observation",
    "url_semantics",
    "model",
}

# Legacy, no-longer-valid source strings this evidence must never contain —
# a regression tripwire for the normalization this milestone introduced.
_STALE_SOURCE_STRINGS = {"crt_sh", "graph"}


class TestEvidenceIdentity:
    async def test_every_evidence_item_has_a_deterministic_id(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")

        assert len(result.findings) > 0
        for finding in result.findings:
            assert len(finding.evidence) > 0
            for i, evidence in enumerate(finding.evidence, start=1):
                assert evidence.id == f"{finding.id}-EV-{i}"

    async def test_evidence_ids_are_stable_across_identical_runs(
        self, investigation_service: InvestigationService
    ) -> None:
        a = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        b = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")

        a_ids = [e.id for f in a.findings for e in f.evidence]
        b_ids = [e.id for f in b.findings for e in f.evidence]
        assert a_ids == b_ids


class TestEvidenceSourceNormalization:
    async def test_every_evidence_source_is_in_the_canonical_vocabulary(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")

        for finding in result.findings:
            for evidence in finding.evidence:
                if evidence.source is not None:
                    assert evidence.source in _VALID_EVIDENCE_SOURCES
                    assert evidence.source not in _STALE_SOURCE_STRINGS


class TestEvidenceGraphTraceability:
    async def test_related_domain_evidence_references_a_real_node_and_edge(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        node_ids = {n.id for n in result.infrastructure_graph.nodes}
        edge_ids = {e.id for e in result.infrastructure_graph.edges}

        related_domain_evidence = [
            e for f in result.findings for e in f.evidence if e.type == "related_domain"
        ]
        assert len(related_domain_evidence) > 0
        for evidence in related_domain_evidence:
            assert evidence.entity_id in node_ids
            assert evidence.relationship_id in edge_ids
            assert evidence.source == "derived-from-observation"

    async def test_domain_age_evidence_references_the_subject_node_with_a_real_timestamp(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        subject_id = next(n.id for n in result.infrastructure_graph.nodes if n.is_subject)

        domain_age_evidence = [
            e for f in result.findings for e in f.evidence if e.type == "domain_age"
        ]
        assert len(domain_age_evidence) == 1
        evidence = domain_age_evidence[0]
        assert evidence.entity_id == subject_id
        assert isinstance(evidence.observed_at, datetime)
        assert evidence.source == "rdap"

    async def test_url_semantics_evidence_never_fabricates_a_graph_or_timestamp_link(
        self, investigation_service: InvestigationService
    ) -> None:
        """A lexical/TLD observation is a fact about the submitted URL
        string, not a timestamped provider call against a graph entity —
        entity_id/relationship_id/observed_at must stay honestly `None`."""
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")

        lexical_evidence = [
            e for f in result.findings for e in f.evidence if e.type == "lexical_match"
        ]
        assert len(lexical_evidence) == 1
        evidence = lexical_evidence[0]
        assert evidence.relationship_id is None
        assert evidence.observed_at is None
        assert evidence.source == "url_semantics"


class TestReportEvidenceConsistency:
    """§24 of the milestone: the report must never run a second
    evidence-generation path — it reuses the exact same `Evidence` objects
    the investigation result already carries."""

    async def test_report_evidence_is_identical_to_investigation_evidence(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        report = ReportBuilder().build(result)

        investigation_evidence_by_finding = {f.id: f.evidence for f in result.findings}
        report_evidence_by_finding = {f.id: f.evidence for f in report.findings}

        assert investigation_evidence_by_finding.keys() == report_evidence_by_finding.keys()
        for finding_id, evidence_list in investigation_evidence_by_finding.items():
            assert evidence_list == report_evidence_by_finding[finding_id]


class TestMissingGraphReference:
    """§27: a stale evidence->entity reference must degrade gracefully,
    never crash. `Evidence` itself places no constraint on `entity_id`/
    `relationship_id` being a real id in any particular graph — that
    invariant is only meaningful (and only ever true) relative to the one
    graph `FindingEngine` built the evidence from; a consumer looking a
    reference up against a *different* graph must handle "not found" as a
    normal case, not an error."""

    def test_an_evidence_item_can_reference_an_id_absent_from_an_arbitrary_graph(self) -> None:
        evidence = Evidence(
            type="related_domain",
            label="Related domain 1",
            value="sibling.example",
            source="derived-from-observation",
            entity_id="domain:sibling.example",
            relationship_id="edge:does-not-exist",
        )
        # Constructing/using the evidence item itself never raises, even
        # though nothing here has validated the ids against any graph —
        # that's a presentation-layer lookup, not a domain invariant.
        assert evidence.entity_id == "domain:sibling.example"
        assert evidence.relationship_id == "edge:does-not-exist"
