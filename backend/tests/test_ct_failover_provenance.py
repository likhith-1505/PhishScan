"""Certificate-transparency failover provenance, end to end.

The failover DECISION and every parser here are the production code
(`providers/ct/failover.py`, `providers/ct/crt_sh.py`,
`providers/ct/cert_spotter.py`); only the HTTP transport is an
`httpx.MockTransport`, so a controlled crt.sh failure can be paired with a
real-shaped Cert Spotter response without either free service being
reachable. What is proven:

  crt.sh unreachable -> failover -> Cert Spotter -> CT result -> graph
  node/edge provenance -> InvestigationResult -> API schema -> SecurityReport

plus the invariant that a live-TLS certificate is never presented as CT
evidence and a CT certificate is never presented as the live one.

Runtime capture of the *live* services (the both-fail path, with crt.sh
timing out and Cert Spotter rate-limited) is recorded separately in
`backend/README.md` — this file is the deterministic, repeatable counterpart.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from datetime import UTC, datetime

import httpx
import pytest

from api.schemas.investigation import to_api_result
from domain.infrastructure.models import InfrastructureGraph, InfrastructureNode
from domain.infrastructure.provenance import EvidenceSource, EvidenceStatus
from domain.investigation.diagnostics import ProviderDiagnostic
from domain.investigation.models import InvestigationResult
from providers.ct.cert_spotter import RealCertSpotterCertificateTransparencyProvider
from providers.ct.crt_sh import RealCrtShCertificateTransparencyProvider
from providers.ct.failover import FailoverCertificateTransparencyProvider
from providers.ct.interface import CertificateTransparencyStatus
from repositories.investigation_repository import InMemoryInvestigationRepository
from services.detection.fusion import WeightedFusion
from services.detection.graph import StructuralGraphDetector
from services.detection.semantic import LexicalSemanticDetector
from services.enrichment.service import EnrichmentService
from services.findings.engine import FindingEngine
from services.graph.builder import GraphBuilder
from services.graph.context import GraphContextCalculator
from services.investigation.orchestrator import InvestigationService
from services.report.builder import ReportBuilder
from tests.fixtures.simulated.asn_provider import MockAsnProvider
from tests.fixtures.simulated.ct_provider import mock_serial_number
from tests.fixtures.simulated.dns_provider import MockDnsProvider
from tests.fixtures.simulated.fixtures import resolve_fixture
from tests.fixtures.simulated.rdap_provider import MockRdapProvider
from tests.fixtures.simulated.tls_provider import MockTlsCertificateProvider
from utils.clock import FixedClock

_NOW = datetime(2026, 8, 1, 12, 0, 0, tzinfo=UTC)
_HOST = "example.com"

Handler = Callable[[httpx.Request], httpx.Response]


# --- CT service response fixtures (shapes mirror real observed responses) ----


def _crt_sh_entry(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "id": 918273645,
        "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
        "common_name": _HOST,
        "name_value": f"{_HOST}\nwww.{_HOST}",
        "entry_timestamp": "2026-07-02T10:00:00",
        "not_before": "2026-07-01T00:00:00",
        "not_after": "2026-09-29T00:00:00",
        "serial_number": "0A1B2C3D",
    }
    base.update(overrides)
    return base


def _cert_spotter_issuance(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "id": "12809115180",
        "tbs_sha256": "a7" * 32,
        "cert_sha256": "b4" * 32,
        "pubkey_sha256": "54" * 32,
        "dns_names": [_HOST, f"portal.{_HOST}"],
        "issuer": {
            "friendly_name": "Sectigo",
            "name": "C=GB, O=Sectigo Limited, CN=Sectigo Public Server Authentication CA OV R36",
            "pubkey_sha256": "2a" * 32,
        },
        "not_before": "2026-07-05T00:00:00Z",
        "not_after": "2026-10-03T23:59:59Z",
        "revoked": False,
    }
    base.update(overrides)
    return base


def _json_response(body: object, status: int = 200, headers: dict[str, str] | None = None) -> httpx.Response:
    return httpx.Response(
        status,
        content=json.dumps(body).encode(),
        headers={"content-type": "application/json", **(headers or {})},
    )


class _RequestLog:
    """Records the host of every outbound CT request the real providers make."""

    def __init__(self) -> None:
        self.hosts: list[str] = []
        self.urls: list[str] = []

    def note(self, request: httpx.Request) -> None:
        self.hosts.append(request.url.host)
        self.urls.append(str(request.url))

    @property
    def crt_sh_called(self) -> bool:
        return "crt.sh" in self.hosts

    @property
    def cert_spotter_called(self) -> bool:
        return "api.certspotter.com" in self.hosts


def _ct_provider(
    log: _RequestLog,
    *,
    crt_sh: Handler,
    cert_spotter: Handler,
) -> FailoverCertificateTransparencyProvider:
    """The production failover over the production providers, HTTP mocked.

    One shared client, routed by host — exactly how `app/dependencies.py`
    wires it in production.
    """

    def handler(request: httpx.Request) -> httpx.Response:
        log.note(request)
        if request.url.host == "crt.sh":
            return crt_sh(request)
        if request.url.host == "api.certspotter.com":
            return cert_spotter(request)
        raise AssertionError(f"unexpected CT host {request.url.host}")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return FailoverCertificateTransparencyProvider(
        RealCrtShCertificateTransparencyProvider(
            http_client=client, clock=FixedClock(_NOW), retry_backoff_seconds=0.0
        ),
        RealCertSpotterCertificateTransparencyProvider(
            http_client=client, clock=FixedClock(_NOW), retry_backoff_seconds=0.0
        ),
        primary_name="crt_sh",
        secondary_name="cert_spotter",
    )


def _investigation_service(ct_provider: FailoverCertificateTransparencyProvider) -> InvestigationService:
    clock = FixedClock(_NOW)
    return InvestigationService(
        enrichment_service=EnrichmentService(
            dns_provider=MockDnsProvider(),
            rdap_provider=MockRdapProvider(clock=clock),
            certificate_provider=ct_provider,
            asn_provider=MockAsnProvider(),
            tls_provider=MockTlsCertificateProvider(clock=clock),
        ),
        graph_builder=GraphBuilder(clock=clock),
        graph_context_calculator=GraphContextCalculator(),
        semantic_detector=LexicalSemanticDetector(),
        graph_detector=StructuralGraphDetector(),
        fusion_detector=WeightedFusion(),
        finding_engine=FindingEngine(),
        repository=InMemoryInvestigationRepository(),
        clock=clock,
    )


# Handlers -------------------------------------------------------------------

_CRT_SH_502: Handler = lambda _r: httpx.Response(  # noqa: E731
    502, content=b"<html>502 Bad Gateway</html>", headers={"content-type": "text/html"}
)
_CRT_SH_EMPTY: Handler = lambda _r: _json_response([])  # noqa: E731
_CERT_SPOTTER_502: Handler = lambda _r: httpx.Response(  # noqa: E731
    502, content=b"upstream down", headers={"content-type": "text/plain"}
)
_CERT_SPOTTER_429: Handler = lambda _r: _json_response(  # noqa: E731
    {"code": "rate_limited", "message": "per-day limit"}, status=429, headers={"retry-after": "600"}
)


def _ct_certificate_nodes(graph: InfrastructureGraph) -> list[InfrastructureNode]:
    return [
        n
        for n in graph.nodes
        if n.type.value == "tls_certificate"
        and n.provenance.source is EvidenceSource.CERTIFICATE_TRANSPARENCY
    ]


def _live_tls_nodes(graph: InfrastructureGraph) -> list[InfrastructureNode]:
    return [
        n
        for n in graph.nodes
        if n.type.value == "tls_certificate" and n.provenance.source is EvidenceSource.LIVE_TLS
    ]


def _ct_diag_rows(result: InvestigationResult) -> dict[str, ProviderDiagnostic]:
    return {
        d.provider: d
        for d in result.diagnostics.providers
        if d.provider.startswith("certificate_transparency")
    }


# --- Case B/C: crt.sh fails, Cert Spotter supplies the certificate ----------


class TestFallbackToCertSpotterSucceeds:
    @pytest.fixture
    def log(self) -> _RequestLog:
        return _RequestLog()

    @pytest.fixture
    def service(self, log: _RequestLog) -> InvestigationService:
        return _investigation_service(
            _ct_provider(
                log,
                crt_sh=_CRT_SH_502,
                cert_spotter=lambda _r: _json_response([_cert_spotter_issuance()]),
            )
        )

    async def test_crt_sh_is_attempted_before_cert_spotter_answers(
        self, service: InvestigationService, log: _RequestLog
    ) -> None:
        await service.investigate(f"https://{_HOST}/")
        assert log.crt_sh_called, "the primary must actually be tried, not skipped"
        assert log.cert_spotter_called, "the secondary must actually be called on primary failure"
        assert log.hosts.index("crt.sh") < log.hosts.index("api.certspotter.com")

    async def test_the_ct_result_is_attributed_to_cert_spotter(
        self, service: InvestigationService, log: _RequestLog
    ) -> None:
        result = await service.investigate(f"https://{_HOST}/")
        # Re-run enrichment directly for the structured CT result.
        enrichment = await service._enrichment.enrich(_HOST)
        ct = enrichment.certificate_transparency
        assert ct is not None
        assert ct.status is CertificateTransparencyStatus.AVAILABLE
        assert ct.providers == ["cert_spotter"]
        assert ct.source is not None and ct.source.provider == "cert_spotter"
        assert [a.provider for a in ct.attempts] == ["crt_sh", "cert_spotter"]
        assert ct.attempts[0].status is CertificateTransparencyStatus.UNAVAILABLE
        assert ct.attempts[0].error_code == "ct_unavailable"
        assert ct.attempts[1].status is CertificateTransparencyStatus.AVAILABLE
        assert result.certificate_transparency_certificate is not None
        assert "Sectigo" in result.certificate_transparency_certificate.issuer

    async def test_the_graph_ct_node_carries_cert_spotter_provenance(
        self, service: InvestigationService
    ) -> None:
        result = await service.investigate(f"https://{_HOST}/")
        ct_nodes = _ct_certificate_nodes(result.infrastructure_graph)
        assert len(ct_nodes) == 1
        node = ct_nodes[0]
        assert node.provenance.provider == "cert_spotter"
        assert node.provenance.status is EvidenceStatus.HISTORICAL
        assert node.metadata["description"] == "Certificate transparency record"

    async def test_the_ct_edges_carry_cert_spotter_provenance(
        self, service: InvestigationService
    ) -> None:
        result = await service.investigate(f"https://{_HOST}/")
        ct_edges = [
            e
            for e in result.infrastructure_graph.edges
            if e.provenance.source is EvidenceSource.CERTIFICATE_TRANSPARENCY
        ]
        assert ct_edges, "expected observed_in_ct / shares_san edges from the CT branch"
        assert {e.type.value for e in ct_edges} >= {"observed_in_ct"}
        assert all(e.provenance.provider == "cert_spotter" for e in ct_edges)
        # The derived structural edge is not CT-sourced and must not be
        # mislabelled as such.
        assert not any(
            e.provenance.source is EvidenceSource.CERTIFICATE_TRANSPARENCY
            for e in result.infrastructure_graph.edges
            if e.type.value == "structurally_identical_to"
        )

    async def test_diagnostics_record_both_ct_services_and_their_outcomes(
        self, service: InvestigationService
    ) -> None:
        result = await service.investigate(f"https://{_HOST}/")
        rows = _ct_diag_rows(result)
        assert "certificate_transparency:crt_sh" in rows
        assert "certificate_transparency:cert_spotter" in rows
        assert rows["certificate_transparency:crt_sh"].status.value == "failed"
        assert rows["certificate_transparency:crt_sh"].error_code == "ct_unavailable"
        assert rows["certificate_transparency:cert_spotter"].status.value == "ok"
        # The combined row still records the stage as a whole.
        assert rows["certificate_transparency"].status.value == "ok"

    async def test_the_report_names_cert_spotter_not_crt_sh(
        self, service: InvestigationService
    ) -> None:
        result = await service.investigate(f"https://{_HOST}/")
        report = ReportBuilder().build(result)
        ct_entries = [e for e in report.evidence_sources if "Certificate Transparency" in e.source]
        assert len(ct_entries) == 1
        assert ct_entries[0].source == "Certificate Transparency (Cert Spotter)"
        # The bug this covers: a Cert Spotter certificate was reported as
        # "crt.sh" evidence — attributing it to a service that returned 502.
        assert not any(e.source == "crt.sh" for e in report.evidence_sources)
        assert "crt.sh" not in ct_entries[0].source

    async def test_api_schema_exposes_the_ct_provider_on_the_graph_node(
        self, service: InvestigationService
    ) -> None:
        result = await service.investigate(f"https://{_HOST}/")
        api = to_api_result(result)
        ct_nodes = [
            n
            for n in api.infrastructure_graph.nodes
            if n.type == "tls_certificate" and n.provenance.source == "certificate_transparency"
        ]
        assert len(ct_nodes) == 1
        assert ct_nodes[0].provenance.provider == "cert_spotter"
        # The SAN-sibling domain node inherits the same CT provenance.
        san_siblings = [
            n
            for n in api.infrastructure_graph.nodes
            if n.type == "domain" and n.provenance.source == "certificate_transparency"
        ]
        assert san_siblings and all(n.provenance.provider == "cert_spotter" for n in san_siblings)
        diag_providers = {d.provider for d in api.diagnostics.providers}
        assert "certificate_transparency:crt_sh" in diag_providers
        assert "certificate_transparency:cert_spotter" in diag_providers

    async def test_repeatable_and_isolated_across_investigations(
        self, service: InvestigationService
    ) -> None:
        labels = []
        for _ in range(3):
            result = await service.investigate(f"https://{_HOST}/")
            node = _ct_certificate_nodes(result.infrastructure_graph)[0]
            labels.append((node.provenance.provider, node.id, node.provenance.status))
        assert len(set(labels)) == 1, "the fallback outcome must be deterministic"
        host_cert_id = labels[0][1]

        # A different target through the same service: the mock Cert Spotter
        # response covers `_HOST` only, so it does not cover this host and no CT
        # certificate node is built — and `_HOST`'s certificate node must not
        # have leaked into this investigation's graph.
        other = await service.investigate("https://unrelated-target.example.net/")
        assert _ct_certificate_nodes(other.infrastructure_graph) == []
        assert host_cert_id not in {n.id for n in other.infrastructure_graph.nodes}
        assert not any(
            e.provenance.source is EvidenceSource.CERTIFICATE_TRANSPARENCY
            for e in other.infrastructure_graph.edges
        )


# --- Case A: crt.sh answers, the secondary is never touched ----------------


class TestCrtShAnswers:
    @pytest.fixture
    def log(self) -> _RequestLog:
        return _RequestLog()

    @pytest.fixture
    def service(self, log: _RequestLog) -> InvestigationService:
        return _investigation_service(
            _ct_provider(
                log,
                crt_sh=lambda _r: _json_response([_crt_sh_entry()]),
                cert_spotter=_CERT_SPOTTER_502,
            )
        )

    async def test_cert_spotter_is_not_called_when_crt_sh_answers(
        self, service: InvestigationService, log: _RequestLog
    ) -> None:
        await service.investigate(f"https://{_HOST}/")
        assert log.crt_sh_called
        assert not log.cert_spotter_called

    async def test_attribution_graph_and_report_all_name_crt_sh(
        self, service: InvestigationService
    ) -> None:
        result = await service.investigate(f"https://{_HOST}/")
        node = _ct_certificate_nodes(result.infrastructure_graph)[0]
        assert node.provenance.provider == "crt_sh"
        report = ReportBuilder().build(result)
        ct_entries = [e for e in report.evidence_sources if "Certificate Transparency" in e.source]
        assert ct_entries == [
            e for e in report.evidence_sources if e.source == "Certificate Transparency (crt.sh)"
        ]
        assert not any(e.source == "Certificate Transparency (Cert Spotter)" for e in report.evidence_sources)


# --- Case F: both fail -> unavailable, never no_data, never fabricated -----


class TestBothProvidersFail:
    @pytest.fixture
    def log(self) -> _RequestLog:
        return _RequestLog()

    @pytest.fixture
    def service(self, log: _RequestLog) -> InvestigationService:
        return _investigation_service(
            _ct_provider(log, crt_sh=_CRT_SH_502, cert_spotter=_CERT_SPOTTER_429)
        )

    async def test_both_services_are_actually_tried(
        self, service: InvestigationService, log: _RequestLog
    ) -> None:
        await service.investigate(f"https://{_HOST}/")
        assert log.crt_sh_called and log.cert_spotter_called

    async def test_ct_is_unavailable_not_no_data(self, service: InvestigationService) -> None:
        result = await service.investigate(f"https://{_HOST}/")
        rows = _ct_diag_rows(result)
        assert set(rows) == {"certificate_transparency"}
        assert rows["certificate_transparency"].status.value == "failed"
        assert rows["certificate_transparency"].error_code == "ct_unavailable"
        assert rows["certificate_transparency"].status.value != "empty"

    async def test_known_limitation_per_service_rows_are_lost_when_every_service_fails(
        self, service: InvestigationService
    ) -> None:
        """Documented in `_certificate_transparency_attempts`: when the whole
        stage fails, the failover raises and `_safe_call` collapses it to a
        single row. The per-service `certificate_transparency:crt_sh` /
        `:cert_spotter` breakdown that exists elsewhere is not emitted here —
        the individual failure modes survive only in the logs. The stage
        outcome stays correct (`ct_unavailable`), which is what matters for
        the security conclusion; this test pins the gap so a future change to
        close it is a deliberate, visible one.
        """
        result = await service.investigate(f"https://{_HOST}/")
        rows = _ct_diag_rows(result)
        assert "certificate_transparency:crt_sh" not in rows
        assert "certificate_transparency:cert_spotter" not in rows

    async def test_no_certificate_or_ct_node_is_fabricated(self, service: InvestigationService) -> None:
        result = await service.investigate(f"https://{_HOST}/")
        assert result.certificate_transparency_certificate is None
        assert _ct_certificate_nodes(result.infrastructure_graph) == []
        assert not any(
            e.type.value == "observed_in_ct" for e in result.infrastructure_graph.edges
        )

    async def test_report_states_ct_absence_without_claiming_no_certificate_exists(
        self, service: InvestigationService
    ) -> None:
        result = await service.investigate(f"https://{_HOST}/")
        report = ReportBuilder().build(result)
        ct_section = next(s for s in report.technical_evidence if s.heading == "Certificate Transparency")
        value = ct_section.rows[0].value or ""
        assert "no certificate transparency evidence was found" in value.lower()
        assert not any("Certificate Transparency" in e.source for e in report.evidence_sources)
        assert not any(e.source == "crt.sh" for e in report.evidence_sources)

    async def test_the_live_tls_certificate_is_still_reported_independently(
        self, service: InvestigationService
    ) -> None:
        result = await service.investigate(f"https://{_HOST}/")
        assert result.certificate is not None  # live handshake is unaffected by CT being down
        report = ReportBuilder().build(result)
        tls_section = next(s for s in report.technical_evidence if s.heading == "TLS Certificate")
        assert tls_section.rows[0].value is not None
        # The live certificate is never promoted into the CT section.
        live_nodes = _live_tls_nodes(result.infrastructure_graph)
        assert len(live_nodes) == 1
        assert live_nodes[0].provenance.source is EvidenceSource.LIVE_TLS


# --- Case: crt.sh empty, Cert Spotter unreachable -> no_data --------------


class TestCrtShEmptyAndCertSpotterFails:
    @pytest.fixture
    def log(self) -> _RequestLog:
        return _RequestLog()

    @pytest.fixture
    def service(self, log: _RequestLog) -> InvestigationService:
        return _investigation_service(
            _ct_provider(log, crt_sh=_CRT_SH_EMPTY, cert_spotter=_CERT_SPOTTER_502)
        )

    async def test_result_is_no_data_not_unavailable(self, service: InvestigationService) -> None:
        enrichment = await service._enrichment.enrich(_HOST)
        ct = enrichment.certificate_transparency
        assert ct is not None
        assert ct.status is CertificateTransparencyStatus.NO_DATA
        assert ct.certificate is None
        # The genuinely-searched provider is the one whose answer is kept.
        assert ct.source is not None and ct.source.provider == "crt_sh"

    async def test_diagnostics_show_crt_sh_empty_and_cert_spotter_failed(
        self, service: InvestigationService
    ) -> None:
        result = await service.investigate(f"https://{_HOST}/")
        rows = _ct_diag_rows(result)
        assert rows["certificate_transparency:crt_sh"].status.value == "empty"
        assert rows["certificate_transparency:cert_spotter"].status.value == "failed"
        # Stage rollup: searched, nothing found — not an outage.
        assert rows["certificate_transparency"].status.value == "empty"


# --- Provenance invariant: live TLS and CT never masquerade as each other --


class TestLiveTlsAndCtAreNeverConflated:
    @pytest.fixture
    def log(self) -> _RequestLog:
        return _RequestLog()

    @pytest.fixture
    def service(self, log: _RequestLog) -> InvestigationService:
        # Cert Spotter reports a DIFFERENT certificate than the one the mock
        # TLS provider serves (different issuer, different fingerprint).
        return _investigation_service(
            _ct_provider(
                log,
                crt_sh=_CRT_SH_502,
                cert_spotter=lambda _r: _json_response(
                    [_cert_spotter_issuance(cert_sha256="cc" * 32, dns_names=[_HOST])]
                ),
            )
        )

    async def test_two_distinct_certificate_nodes_with_distinct_sources(
        self, service: InvestigationService
    ) -> None:
        result = await service.investigate(f"https://{_HOST}/")
        ct_nodes = _ct_certificate_nodes(result.infrastructure_graph)
        live_nodes = _live_tls_nodes(result.infrastructure_graph)
        assert len(ct_nodes) == 1 and len(live_nodes) == 1
        assert ct_nodes[0].id != live_nodes[0].id
        assert ct_nodes[0].provenance.provider == "cert_spotter"
        assert live_nodes[0].provenance.provider == "mock_tls"

    async def test_the_ct_issuer_never_appears_in_the_live_tls_report_section(
        self, service: InvestigationService
    ) -> None:
        result = await service.investigate(f"https://{_HOST}/")
        report = ReportBuilder().build(result)
        tls_section = next(s for s in report.technical_evidence if s.heading == "TLS Certificate")
        tls_text = " ".join(r.value or "" for r in tls_section.rows)
        assert "Sectigo" not in tls_text  # the CT issuer
        ct_section = next(s for s in report.technical_evidence if s.heading == "Certificate Transparency")
        ct_text = ct_section.rows[0].value or ""
        assert result.certificate is not None
        assert result.certificate.issuer not in ct_text  # the live issuer

    async def test_no_ct_node_ever_carries_a_live_tls_source(self, service: InvestigationService) -> None:
        result = await service.investigate(f"https://{_HOST}/")
        for node in result.infrastructure_graph.nodes:
            if node.metadata.get("description") == "Certificate transparency record":
                assert node.provenance.source is EvidenceSource.CERTIFICATE_TRANSPARENCY
            if node.metadata.get("description") == "Live TLS certificate":
                assert node.provenance.source is EvidenceSource.LIVE_TLS


# --- Merge/dedup: the same certificate from CT and live TLS ---------------


class TestSameCertificateFromBothObservations:
    @pytest.fixture
    def log(self) -> _RequestLog:
        return _RequestLog()

    @pytest.fixture
    def service(self, log: _RequestLog) -> InvestigationService:
        # Make the Cert Spotter certificate byte-identical to the one the mock
        # TLS provider serves: same fingerprint => same content-addressed id.
        fixture = resolve_fixture(_HOST)
        live_serial = mock_serial_number(fixture.certificate)
        live_fingerprint = hashlib.sha256(f"mock-fingerprint:{live_serial}".encode()).hexdigest()
        return _investigation_service(
            _ct_provider(
                log,
                crt_sh=_CRT_SH_502,
                cert_spotter=lambda _r: _json_response(
                    [_cert_spotter_issuance(cert_sha256=live_fingerprint, dns_names=[_HOST])]
                ),
            )
        )

    async def test_a_single_certificate_node_survives(self, service: InvestigationService) -> None:
        result = await service.investigate(f"https://{_HOST}/")
        cert_nodes = [n for n in result.infrastructure_graph.nodes if n.type.value == "tls_certificate"]
        assert len(cert_nodes) == 1

    async def test_the_merged_node_keeps_directly_observed_live_tls_provenance(
        self, service: InvestigationService
    ) -> None:
        result = await service.investigate(f"https://{_HOST}/")
        cert_node = next(n for n in result.infrastructure_graph.nodes if n.type.value == "tls_certificate")
        assert cert_node.provenance.source is EvidenceSource.LIVE_TLS

    async def test_both_relationships_are_recorded_and_ct_provenance_rides_the_edge(
        self, service: InvestigationService
    ) -> None:
        result = await service.investigate(f"https://{_HOST}/")
        by_type = {e.type.value: e for e in result.infrastructure_graph.edges}
        assert "presents_cert" in by_type
        assert "observed_in_ct" in by_type
        assert by_type["presents_cert"].provenance.source is EvidenceSource.LIVE_TLS
        assert by_type["observed_in_ct"].provenance.source is EvidenceSource.CERTIFICATE_TRANSPARENCY
        assert by_type["observed_in_ct"].provenance.provider == "cert_spotter"

    async def test_report_still_attributes_ct_evidence_to_cert_spotter_via_the_edge(
        self, service: InvestigationService
    ) -> None:
        result = await service.investigate(f"https://{_HOST}/")
        report = ReportBuilder().build(result)
        ct_entries = [e for e in report.evidence_sources if "Certificate Transparency" in e.source]
        assert ct_entries and ct_entries[0].source == "Certificate Transparency (Cert Spotter)"


# --- The report label helper in isolation --------------------------------


class TestCtEvidenceSourceLabel:
    """`_ct_evidence_source_label` over a real investigation whose CT node
    provenance is rewritten to each provider identity in turn."""

    @staticmethod
    def _with_ct_provider(result: InvestigationResult, provider: str | None) -> InvestigationResult:
        from domain.infrastructure.provenance import EvidenceProvenance

        graph = result.infrastructure_graph
        status = (
            EvidenceStatus.UNAVAILABLE
            if provider is None
            else EvidenceStatus.SIMULATED
            if provider.startswith("mock_")
            else EvidenceStatus.HISTORICAL
        )

        def rewrite(prov: EvidenceProvenance) -> EvidenceProvenance:
            if prov.source is not EvidenceSource.CERTIFICATE_TRANSPARENCY:
                return prov
            return prov.model_copy(update={"provider": provider, "status": status})

        nodes = [n.model_copy(update={"provenance": rewrite(n.provenance)}) for n in graph.nodes]
        edges = [e.model_copy(update={"provenance": rewrite(e.provenance)}) for e in graph.edges]
        return result.model_copy(
            update={"infrastructure_graph": InfrastructureGraph(nodes=nodes, edges=edges)}
        )

    @pytest.mark.parametrize(
        "provider,expected",
        [
            ("crt_sh", "Certificate Transparency (crt.sh)"),
            ("cert_spotter", "Certificate Transparency (Cert Spotter)"),
            ("mock_ct", "Certificate Transparency"),
            (None, "Certificate Transparency"),
        ],
    )
    async def test_label_reflects_the_answering_provider(
        self, investigation_service: InvestigationService, provider: str | None, expected: str
    ) -> None:
        base = await investigation_service.investigate("https://wikipedia.org/")
        assert base.certificate_transparency_certificate is not None
        result = self._with_ct_provider(base, provider)
        report = ReportBuilder().build(result)
        ct_entries = [e for e in report.evidence_sources if "Certificate Transparency" in e.source]
        assert len(ct_entries) == 1
        assert ct_entries[0].source == expected
