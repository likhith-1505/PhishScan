"""Cross-cutting invariants: one investigation, one set of facts.

Every assertion here is about *coherence between sections* of a single
result, which is the class of bug that produced an Overview, a graph, a
certificate panel and a report that disagreed with each other. Individually
each section was fine; the failure was only visible by comparing them, which
is exactly what nothing was doing.

These run against the real orchestrator in mock mode, because the invariants
must hold regardless of which providers ran — a coherent investigation built
from simulated evidence and one built from observed evidence are structurally
the same object.
"""

from __future__ import annotations

import pytest

from domain.infrastructure.enums import NodeType
from domain.investigation.diagnostics import ProviderStatus
from services.investigation.orchestrator import InvestigationService
from tests.conftest import LEGITIMATE_HOSTNAME, PHISHING_HOSTNAME

_TARGETS = [
    f"https://{LEGITIMATE_HOSTNAME}",
    f"https://{PHISHING_HOSTNAME}/login",
    "https://example.com",
    "https://google.com",
    "https://an-entirely-unrelated-domain.dev",
]


class TestEverythingBelongsToThisInvestigation:
    @pytest.mark.parametrize("url", _TARGETS)
    async def test_the_subject_node_is_the_investigated_domain(
        self, investigation_service: InvestigationService, url: str
    ) -> None:
        result = await investigation_service.investigate(url)
        subject = next(n for n in result.infrastructure_graph.nodes if n.is_subject)
        assert subject.label == result.domain

    @pytest.mark.parametrize("url", _TARGETS)
    async def test_every_edge_references_nodes_in_this_graph(
        self, investigation_service: InvestigationService, url: str
    ) -> None:
        result = await investigation_service.investigate(url)
        node_ids = {n.id for n in result.infrastructure_graph.nodes}
        for edge in result.infrastructure_graph.edges:
            assert edge.source in node_ids, f"{edge.id} points at a node outside this graph"
            assert edge.target in node_ids, f"{edge.id} points at a node outside this graph"

    @pytest.mark.parametrize("url", _TARGETS)
    async def test_the_summary_matches_the_graph_and_the_dns_records(
        self, investigation_service: InvestigationService, url: str
    ) -> None:
        """The Overview strip, the graph and the DNS panel each read the same
        fields from different places; they used to be able to disagree."""
        result = await investigation_service.investigate(url)
        graph = result.infrastructure_graph

        ip_labels = {n.label for n in graph.nodes if n.type is NodeType.IP}
        dns_addresses = {r.value for r in result.dns_records if r.type in ("A", "AAAA")}
        assert ip_labels == dns_addresses

        if result.infrastructure.ip_address is not None:
            assert result.infrastructure.ip_address in dns_addresses

        ns_labels = {n.label for n in graph.nodes if n.type is NodeType.NAMESERVER}
        dns_nameservers = {r.value.lower() for r in result.dns_records if r.type == "NS"}
        assert ns_labels == dns_nameservers

        if result.infrastructure.asn is not None:
            assert result.infrastructure.asn in {n.label for n in graph.nodes if n.type is NodeType.ASN}
        if result.infrastructure.registrar is not None:
            assert result.infrastructure.registrar in {
                n.label for n in graph.nodes if n.type is NodeType.REGISTRAR
            }

    @pytest.mark.parametrize("url", _TARGETS)
    async def test_the_certificate_shown_is_the_one_the_graph_points_at(
        self, investigation_service: InvestigationService, url: str
    ) -> None:
        """The single most important consistency rule, and the one whose
        absence let a CT entry be displayed as the live certificate."""
        result = await investigation_service.investigate(url)
        graph = result.infrastructure_graph

        from domain.infrastructure.enums import EdgeType

        presents = next((e for e in graph.edges if e.type is EdgeType.PRESENTS_CERT), None)
        if result.certificate is None:
            assert presents is None, "a certificate edge exists with no certificate to show"
        else:
            assert presents is not None
            node = next(n for n in graph.nodes if n.id == presents.target)
            assert node.label == result.certificate.issuer
            assert node.metadata["serial_number"] == result.certificate.serial_number
            assert node.provenance.source.value == "live_tls"

        observed_in_ct = next((e for e in graph.edges if e.type is EdgeType.OBSERVED_IN_CT), None)
        if result.certificate_transparency_certificate is None:
            assert observed_in_ct is None
        else:
            assert observed_in_ct is not None
            node = next(n for n in graph.nodes if n.id == observed_in_ct.target)
            assert node.metadata["serial_number"] == result.certificate_transparency_certificate.serial_number

    @pytest.mark.parametrize("url", _TARGETS)
    async def test_counts_are_derived_from_the_records_they_count(
        self, investigation_service: InvestigationService, url: str
    ) -> None:
        result = await investigation_service.investigate(url)
        assert result.diagnostics.graph_node_count == len(result.infrastructure_graph.nodes)
        assert result.diagnostics.graph_edge_count == len(result.infrastructure_graph.edges)
        assert result.related_domains_total == len(result.related_domains)
        assert result.suspicious_neighbors_count == sum(
            1 for d in result.related_domains if d.risk_category.value != "low"
        )

    @pytest.mark.parametrize("url", _TARGETS)
    async def test_finding_evidence_points_at_entities_in_this_graph(
        self, investigation_service: InvestigationService, url: str
    ) -> None:
        result = await investigation_service.investigate(url)
        node_ids = {n.id for n in result.infrastructure_graph.nodes}
        edge_ids = {e.id for e in result.infrastructure_graph.edges}
        for finding in result.findings:
            for evidence in finding.evidence:
                if evidence.entity_id is not None:
                    assert evidence.entity_id in node_ids
                if evidence.relationship_id is not None:
                    assert evidence.relationship_id in edge_ids


class TestNoCrossInvestigationLeakage:
    async def test_two_investigations_share_no_infrastructure(
        self, investigation_service: InvestigationService
    ) -> None:
        a = await investigation_service.investigate("https://first-target.example")
        b = await investigation_service.investigate("https://second-target.example")

        def facts(result) -> set[str]:  # noqa: ANN001 - local helper
            values = {n.label for n in result.infrastructure_graph.nodes if n.type is NodeType.IP}
            values |= {r.value for r in result.dns_records if r.type in ("A", "AAAA")}
            if result.certificate:
                values.add(result.certificate.serial_number)
            return values

        assert facts(a) and facts(b)
        assert facts(a).isdisjoint(facts(b))

    async def test_re_investigating_a_target_does_not_inherit_the_previous_one(
        self, investigation_service: InvestigationService
    ) -> None:
        await investigation_service.investigate("https://google.com")
        second = await investigation_service.investigate("https://example.com")

        blob = second.model_dump_json()
        assert "google.com" not in blob
        assert second.domain == "example.com"


class TestProviderDiagnosticsReflectRealExecution:
    async def test_one_diagnostic_per_provider_call(self, investigation_service: InvestigationService) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        providers = [p.provider for p in result.diagnostics.providers]
        # `provider:detail` rows are per-attempt detail sitting *alongside* the
        # provider's own row, not extra provider calls — certificate
        # transparency records one per CT service tried, ASN one per resolved
        # address. The invariant is about the base providers.
        base = [p for p in providers if ":" not in p]
        assert sorted(base) == sorted({"dns", "rdap", "certificate_transparency", "asn", "live_tls"})
        assert len(base) == len(set(base)), "a provider was called more than once per investigation"
        assert len(providers) == len(set(providers)), "a duplicate diagnostic row was emitted"

    async def test_mock_mode_reports_every_provider_as_simulated(
        self, investigation_service: InvestigationService
    ) -> None:
        """The claim that must never be wrong: a run that contacted nothing
        cannot report itself as a successful provider lookup."""
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        for diagnostic in result.diagnostics.providers:
            assert diagnostic.status is ProviderStatus.SIMULATED, diagnostic.provider

    async def test_a_record_count_is_reported_where_it_is_meaningful(
        self, investigation_service: InvestigationService
    ) -> None:
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        dns = next(p for p in result.diagnostics.providers if p.provider == "dns")
        assert dns.record_count == len(result.dns_records)


class TestNoConclusionWithoutEvidence:
    """Absence of evidence must never be presented as evidence of absence.

    The most consequential thing this product can get wrong is telling someone
    a domain looks fine when nothing was ever observed about it. Two places
    used to do exactly that with no reference to what had been collected: the
    headline summary, and the baseline finding.
    """

    async def test_zero_coverage_produces_an_unassessed_summary(self, monkeypatch) -> None:  # noqa: ANN001
        from providers.errors import ProviderError, ProviderErrorCode
        from repositories.investigation_repository import InMemoryInvestigationRepository
        from services.detection.fusion import WeightedFusion
        from services.detection.graph import StructuralGraphDetector
        from services.detection.semantic import LexicalSemanticDetector
        from services.enrichment.service import EnrichmentService
        from services.findings.engine import FindingEngine
        from services.graph.builder import GraphBuilder
        from services.graph.context import GraphContextCalculator

        class Dead:
            """Every provider unavailable — the state a real outage produces."""

            async def lookup(self, *args: object, **kwargs: object) -> object:
                raise ProviderError(ProviderErrorCode.DNS_TIMEOUT, "unavailable")

            async def inspect(self, *args: object, **kwargs: object) -> object:
                raise ProviderError(ProviderErrorCode.TLS_TIMEOUT, "unavailable")

        dead = Dead()
        service = InvestigationService(
            enrichment_service=EnrichmentService(
                dns_provider=dead,  # type: ignore[arg-type]
                rdap_provider=dead,  # type: ignore[arg-type]
                certificate_provider=dead,  # type: ignore[arg-type]
                asn_provider=dead,  # type: ignore[arg-type]
                tls_provider=dead,  # type: ignore[arg-type]
            ),
            graph_builder=GraphBuilder(),
            graph_context_calculator=GraphContextCalculator(),
            semantic_detector=LexicalSemanticDetector(),
            graph_detector=StructuralGraphDetector(),
            fusion_detector=WeightedFusion(),
            finding_engine=FindingEngine(),
            repository=InMemoryInvestigationRepository(),
        )

        result = await service.investigate("https://nothing-resolves-here.example")

        assert result.evidence_coverage == 0
        # No reassurance, and no verdict language, on no evidence.
        assert "has not been assessed" in result.summary
        for phrase in ("not associated with", "points to malicious intent", "no single indicator"):
            assert phrase not in result.summary

        # ...and the finding agrees rather than contradicting it.
        assert [f.title for f in result.findings] == ["Insufficient Evidence"]

        # The graph holds only the submitted target: nothing was observed to
        # attach to it, and nothing was invented to fill the gap.
        assert len(result.infrastructure_graph.nodes) == 1
        assert result.infrastructure_graph.nodes[0].is_subject
        assert result.infrastructure_graph.edges == []
        assert result.certificate is None
        assert result.certificate_transparency_certificate is None
        assert result.dns_records == []
        assert result.related_domains == []
