"""Boundary audit (#15, second pass): invariants across the whole chain.

`test_boundary_end_to_end.py` follows one fact (the resolved IP) through
every boundary. This file locks in the *structural* guarantees the audit's
success criterion depends on, each as its own assertion:

  domain -> SQLite -> (restart) -> API      : no serialization/persistence drift
  domain -> report -> API                   : report graph == investigation graph
  report                                    : every fact traces back to the investigation
  comparison                                : id-based, order-independent, ids exist in sources
  history                                   : compact item agrees with the full record
  enums                                     : nothing the backend can emit is unknown to the frontend
  certificate transparency                  : the report names the service that answered (audit §16)

Deterministic: the mock-provider `investigation_service` fixture, plus — for
the CT-provider cases — the real failover over `httpx.MockTransport` (shared
with `test_ct_failover_provenance.py`).
"""

from __future__ import annotations

import random
from pathlib import Path

import pytest

from api.schemas.investigation import to_api_list_item, to_api_result
from api.schemas.report import to_api_report
from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.provenance import EvidenceSource, EvidenceStatus
from domain.investigation.comparison import compare_investigations
from domain.investigation.diagnostics import ProviderStatus
from domain.investigation.enums import (
    Classification,
    EnrichmentProvenance,
    GraphContextStrength,
    GraphEvaluationState,
    ModelStatus,
    RiskCategory,
    SignalCategory,
)
from domain.investigation.models import Investigation, InvestigationResult
from domain.investigation.url import NormalizedUrl
from repositories.investigation_repository import SqliteInvestigationRepository
from repositories.sqlite_store import SqliteStore
from services.investigation.orchestrator import InvestigationService
from services.report.builder import ReportBuilder
from services.report.pdf_renderer import PdfRenderer
from tests.conftest import LEGITIMATE_HOSTNAME, PHISHING_HOSTNAME
from tests.test_ct_failover_provenance import (
    _CERT_SPOTTER_429,
    _CERT_SPOTTER_502,
    _CRT_SH_502,
    _CRT_SH_EMPTY,
    _cert_spotter_issuance,
    _crt_sh_entry,
    _ct_provider,
    _investigation_service,
    _json_response,
    _RequestLog,
)


def _tracking(result: InvestigationResult) -> Investigation:
    return Investigation(
        id=result.id,
        target_url=NormalizedUrl(
            original=result.url,
            scheme="https",
            hostname=result.domain,
            port=None,
            path="",
            query=None,
            canonical=result.url,
        ),
        created_at=result.submitted_at,
        status="running",
    ).with_result(result, completed_at=result.completed_at or result.submitted_at)


async def _persist_and_reload(db: str, result: InvestigationResult) -> InvestigationResult:
    await SqliteInvestigationRepository(SqliteStore(db)).create(_tracking(result))
    # A brand-new store object over the same file — the closest a test gets to
    # a process restart.
    restored = await SqliteInvestigationRepository(SqliteStore(db)).get(result.id)
    assert restored is not None and restored.result is not None
    return restored.result


class TestNoSerializationOrPersistenceDrift:
    async def test_full_api_response_is_identical_before_and_after_a_restart(
        self, tmp_path: Path, investigation_service: InvestigationService
    ) -> None:
        db = str(tmp_path / "phishscan.db")
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")

        before = to_api_result(result).model_dump(mode="json", by_alias=True)
        reloaded = await _persist_and_reload(db, result)
        after = to_api_result(reloaded).model_dump(mode="json", by_alias=True)

        assert before == after, "the wire response drifted across a SQLite round-trip + restart"
        # And the domain object itself round-trips byte-identically.
        assert reloaded == result

    async def test_every_datetime_survives_the_round_trip_to_microseconds(
        self, tmp_path: Path, investigation_service: InvestigationService
    ) -> None:
        db = str(tmp_path / "phishscan.db")
        result = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        reloaded = await _persist_and_reload(db, result)

        assert reloaded.submitted_at == result.submitted_at
        assert reloaded.completed_at == result.completed_at
        assert reloaded.submitted_at.tzinfo is not None
        # first_seen on graph nodes is provider-observed; it must not be
        # replaced with the load time.
        for original, restored in zip(
            result.infrastructure_graph.nodes, reloaded.infrastructure_graph.nodes, strict=True
        ):
            assert restored.first_seen == original.first_seen
            assert restored.provenance.observed_at == original.provenance.observed_at


class TestHistoryItemAgreesWithTheFullRecord:
    async def test_list_item_fields_match_and_created_at_equals_submitted_at(
        self, tmp_path: Path, investigation_service: InvestigationService
    ) -> None:
        db = str(tmp_path / "phishscan.db")
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        await SqliteInvestigationRepository(SqliteStore(db)).create(_tracking(result))

        listed = await SqliteInvestigationRepository(SqliteStore(db)).list()
        item = to_api_list_item(next(i for i in listed if i.id == result.id))

        assert item.verdict == result.risk_category.value
        assert item.risk_score == result.risk_score
        assert item.finding_count == len(result.findings)
        assert item.target_domain == result.domain
        assert item.created_at == result.submitted_at

    async def test_history_is_ordered_newest_first_by_insertion_not_by_string(
        self, tmp_path: Path, investigation_service: InvestigationService
    ) -> None:
        db = str(tmp_path / "phishscan.db")
        repo = SqliteInvestigationRepository(SqliteStore(db))
        first = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        second = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        await repo.create(_tracking(first))
        await repo.create(_tracking(second))

        listed = await SqliteInvestigationRepository(SqliteStore(db)).list()
        assert [i.id for i in listed] == [second.id, first.id]


class TestReportIsDerivedOnlyFromTheInvestigation:
    @pytest.fixture
    async def pair(
        self, tmp_path: Path, investigation_service: InvestigationService
    ) -> tuple[InvestigationResult, object]:
        db = str(tmp_path / "phishscan.db")
        result = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        reloaded = await _persist_and_reload(db, result)
        report = ReportBuilder().build(reloaded)
        return result, report

    async def test_report_graph_ids_are_exactly_the_investigation_graph_ids(self, pair) -> None:  # type: ignore[no-untyped-def]
        result, report = pair
        api = to_api_report(report).model_dump(mode="json", by_alias=True)
        report_nodes = {n["id"] for n in api["infrastructure"]["graph"]["nodes"]}
        report_edges = {e["id"] for e in api["infrastructure"]["graph"]["edges"]}
        assert report_nodes == {n.id for n in result.infrastructure_graph.nodes}
        assert report_edges == {e.id for e in result.infrastructure_graph.edges}

    async def test_report_graph_provenance_is_carried_verbatim(self, pair) -> None:  # type: ignore[no-untyped-def]
        result, report = pair
        inv_prov = {
            n.id: (n.provenance.source, n.provenance.status, n.provenance.provider)
            for n in result.infrastructure_graph.nodes
        }
        rep_prov = {
            n.id: (n.provenance.source, n.provenance.status, n.provenance.provider)
            for n in report.infrastructure.graph.nodes
        }
        assert inv_prov == rep_prov

    async def test_every_report_headline_fact_traces_back_to_the_investigation(self, pair) -> None:  # type: ignore[no-untyped-def]
        result, report = pair
        assert report.metadata.investigation_id == result.id
        assert report.metadata.report_id == f"report_{result.id}"
        assert report.metadata.domain == result.domain
        assert report.metadata.target_url == result.url
        assert report.metadata.verdict == result.risk_category
        assert report.metadata.classification == result.classification
        assert report.assessment.risk_score == result.risk_score
        assert report.assessment.evidence_coverage == result.evidence_coverage
        assert report.assessment.model_confidence == result.model_confidence
        assert report.assessment.model_status == result.model_status
        assert report.executive_summary.findings_count == len(result.findings)
        # findings are the investigation's own findings, re-sorted only
        assert {f.id for f in report.findings} == {f.id for f in result.findings}

    async def test_report_pdf_is_real_bytes(self, pair) -> None:  # type: ignore[no-untyped-def]
        _, report = pair
        pdf = PdfRenderer().render(report)
        assert pdf[:4] == b"%PDF"
        assert len(pdf) > 1000


class TestComparisonIsIdentityBasedAndOrderIndependent:
    @staticmethod
    def _shuffle(result: InvestigationResult, seed: int) -> InvestigationResult:
        rng = random.Random(seed)
        nodes = list(result.infrastructure_graph.nodes)
        edges = list(result.infrastructure_graph.edges)
        rng.shuffle(nodes)
        rng.shuffle(edges)
        return result.model_copy(
            update={
                "infrastructure_graph": result.infrastructure_graph.model_copy(
                    update={"nodes": nodes, "edges": edges}
                )
            }
        )

    async def test_comparison_content_is_invariant_under_node_and_edge_shuffling(
        self, investigation_service: InvestigationService
    ) -> None:
        a = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        b = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/other")

        baseline = compare_investigations(a, b)
        shuffled = compare_investigations(self._shuffle(a, 1), self._shuffle(b, 2))

        assert {n.id for n in shuffled.added_nodes} == {n.id for n in baseline.added_nodes}
        assert {n.id for n in shuffled.removed_nodes} == {n.id for n in baseline.removed_nodes}
        assert {e.id for e in shuffled.added_edges} == {e.id for e in baseline.added_edges}
        assert {e.id for e in shuffled.removed_edges} == {e.id for e in baseline.removed_edges}
        assert shuffled.unchanged_node_count == baseline.unchanged_node_count
        assert shuffled.unchanged_edge_count == baseline.unchanged_edge_count

    async def test_every_compared_id_exists_in_its_source_graph(
        self, investigation_service: InvestigationService
    ) -> None:
        a = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login")
        b = await investigation_service.investigate(f"https://{PHISHING_HOSTNAME}/login/2")

        comparison = compare_investigations(a, b)
        earlier, later = (a, b) if a.submitted_at <= b.submitted_at else (b, a)
        earlier_nodes = {n.id for n in earlier.infrastructure_graph.nodes}
        later_nodes = {n.id for n in later.infrastructure_graph.nodes}
        earlier_edges = {e.id for e in earlier.infrastructure_graph.edges}
        later_edges = {e.id for e in later.infrastructure_graph.edges}

        assert all(n.id in later_nodes for n in comparison.added_nodes)
        assert all(n.id in earlier_nodes for n in comparison.removed_nodes)
        assert all(e.id in later_edges for e in comparison.added_edges)
        assert all(e.id in earlier_edges for e in comparison.removed_edges)

    async def test_comparison_is_argument_order_independent_even_with_equal_timestamps(
        self, investigation_service: InvestigationService
    ) -> None:
        # The mock fixture uses a FixedClock, so these two share a submitted_at
        # exactly — the case that used to make `compare(a,b) != compare(b,a)`.
        a = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        b = await investigation_service.investigate(f"https://{LEGITIMATE_HOSTNAME}")
        assert a.submitted_at == b.submitted_at

        forward = compare_investigations(a, b)
        backward = compare_investigations(b, a)
        assert forward == backward
        # Deterministic tie-break: the lexicographically smaller id is `earlier`.
        assert forward.earlier_investigation_id == min(a.id, b.id)
        assert forward.later_investigation_id == max(a.id, b.id)


class TestEnumSurfaceMatchesTheFrontendContract:
    """Every value the backend can put on the wire must be one the frontend's
    Zod schema (`src/types/schemas.ts`, `src/types/investigation-enums.ts`)
    already understands. These sets are transcribed from those files; a
    backend enum growing a value the frontend does not know is exactly the
    silent-contract-drift this test exists to make loud.
    """

    def test_risk_category(self) -> None:
        assert {c.value for c in RiskCategory} == {
            "low", "guarded", "suspicious", "high_risk", "critical", "unassessed"
        }

    def test_classification(self) -> None:
        assert {c.value for c in Classification} == {
            "legitimate", "suspicious", "phishing", "insufficient_evidence"
        }

    def test_model_status(self) -> None:
        assert {s.value for s in ModelStatus} == {"experimental", "production"}

    def test_enrichment_provenance(self) -> None:
        assert {p.value for p in EnrichmentProvenance} == {"observed", "simulated", "unknown"}

    def test_graph_evaluation_state(self) -> None:
        assert {s.value for s in GraphEvaluationState} == {"evaluated", "no_observed_infrastructure"}

    def test_graph_context_strength(self) -> None:
        assert {s.value for s in GraphContextStrength} == {"limited", "moderate", "rich"}

    def test_provider_status(self) -> None:
        assert {s.value for s in ProviderStatus} == {"ok", "empty", "failed", "simulated"}

    def test_signal_category(self) -> None:
        assert {c.value for c in SignalCategory} == {
            "url_semantics", "infrastructure", "certificate", "dns", "reputation"
        }

    def test_edge_type(self) -> None:
        assert {e.value for e in EdgeType} == {
            "resolves_to", "announced_by", "registered_with", "delegated_to",
            "presents_cert", "observed_in_ct", "shares_san", "structurally_identical_to",
        }

    def test_evidence_source_and_status(self) -> None:
        assert {s.value for s in EvidenceSource} == {
            "target", "dns", "rdap", "live_tls", "certificate_transparency", "asn",
            "derived-from-observation",
        }
        assert {s.value for s in EvidenceStatus} == {
            "observed", "historical", "simulated", "derived", "unavailable"
        }

    def test_node_types_the_graph_builder_can_actually_emit_are_all_known_to_the_frontend(self) -> None:
        """`NodeType` also declares `html_hash`/`favicon_hash`, reserved for
        later content-hash clustering and never constructed today — the
        frontend's `InfrastructureNodeType` union documents the same and
        excludes them deliberately. If the graph builder starts emitting one
        without the frontend union (and `src/types/schemas.ts`'s hard
        `z.enum`) being updated, this fails.
        """
        import services.graph.builder as builder_module

        source = builder_module.__file__
        with open(source, encoding="utf-8") as handle:
            builder_src = handle.read()
        emittable = {nt for nt in NodeType if f"NodeType.{nt.name}" in builder_src}

        frontend_known = {"domain", "ip", "asn", "registrar", "nameserver", "tls_certificate"}
        assert {nt.value for nt in emittable} <= frontend_known
        assert {nt.value for nt in emittable} == frontend_known, (
            "the graph builder emits a node type the frontend union does not list"
        )
        assert {NodeType.HTML_HASH, NodeType.FAVICON_HASH}.isdisjoint(emittable)


class TestCertificateTransparencyProviderProvenanceRegression:
    """Audit §16, mandatory. The report names the CT service that actually
    answered — never a hardcoded "crt.sh". Runs the real failover over the
    real crt.sh / Cert Spotter providers with only the HTTP transport mocked.
    """

    async def test_crt_sh_down_cert_spotter_up_report_names_cert_spotter(self) -> None:
        log = _RequestLog()
        service = _investigation_service(
            _ct_provider(
                log,
                crt_sh=_CRT_SH_502,
                cert_spotter=lambda _r: _json_response([_cert_spotter_issuance()]),
            )
        )
        result = await service.investigate("https://example.com/")
        report = ReportBuilder().build(result)
        api = to_api_report(report).model_dump(mode="json", by_alias=True)

        ct_sources = [e["source"] for e in api["evidenceSources"] if "Certificate Transparency" in e["source"]]
        assert ct_sources == ["Certificate Transparency (Cert Spotter)"]
        assert not any(e["source"] == "crt.sh" for e in api["evidenceSources"])

    async def test_crt_sh_up_report_names_crt_sh(self) -> None:
        log = _RequestLog()
        service = _investigation_service(
            _ct_provider(
                log,
                crt_sh=lambda _r: _json_response([_crt_sh_entry()]),
                cert_spotter=_CERT_SPOTTER_502,
            )
        )
        result = await service.investigate("https://example.com/")
        report = ReportBuilder().build(result)
        ct_sources = [e.source for e in report.evidence_sources if "Certificate Transparency" in e.source]
        assert ct_sources == ["Certificate Transparency (crt.sh)"]

    async def test_both_ct_services_down_report_has_no_ct_evidence_source(self) -> None:
        log = _RequestLog()
        service = _investigation_service(
            _ct_provider(log, crt_sh=_CRT_SH_502, cert_spotter=_CERT_SPOTTER_429)
        )
        result = await service.investigate("https://example.com/")
        report = ReportBuilder().build(result)

        assert result.certificate_transparency_certificate is None
        assert not any("Certificate Transparency" in e.source for e in report.evidence_sources)
        assert not any(e.source == "crt.sh" for e in report.evidence_sources)
        ct_section = next(
            s for s in report.technical_evidence if s.heading == "Certificate Transparency"
        )
        assert "no certificate transparency evidence was found" in (ct_section.rows[0].value or "").lower()

    async def test_ct_unavailable_is_not_ct_empty_at_the_api_boundary(self) -> None:
        log = _RequestLog()
        unavailable = _investigation_service(
            _ct_provider(log, crt_sh=_CRT_SH_502, cert_spotter=_CERT_SPOTTER_429)
        )
        no_data = _investigation_service(
            _ct_provider(_RequestLog(), crt_sh=_CRT_SH_EMPTY, cert_spotter=_CERT_SPOTTER_502)
        )
        r_unavailable = await unavailable.investigate("https://example.com/")
        r_no_data = await no_data.investigate("https://example.com/")

        def ct_stage_row(result: InvestigationResult) -> dict[str, object]:
            api = to_api_result(result).model_dump(mode="json", by_alias=True)
            return next(
                p for p in api["diagnostics"]["providers"] if p["provider"] == "certificate_transparency"
            )

        u = ct_stage_row(r_unavailable)
        n = ct_stage_row(r_no_data)
        assert u["status"] == "failed" and u["errorCode"] == "ct_unavailable" and u["success"] is False
        assert n["status"] == "empty" and n["success"] is True
        # Neither fabricates a certificate; with response_model_exclude_none the
        # field is simply absent from the wire, never a null or a placeholder.
        for result in (r_unavailable, r_no_data):
            assert result.certificate_transparency_certificate is None
            wire = to_api_result(result).model_dump(mode="json", by_alias=True, exclude_none=True)
            assert "certificateTransparencyCertificate" not in wire
