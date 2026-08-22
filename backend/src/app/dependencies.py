"""Composition root: the one place that chooses concrete implementations.

This is the *only* file that should ever import a concrete provider or
detector implementation. `InvestigationService` and everything it calls
only ever see the abstract interfaces — see `services/investigation/orchestrator.py`.

Every enrichment provider follows the same, deliberately boring shape:

    PHISHSCAN_ENRICHMENT_MODE=real  -> Real<X>Provider   (network, observed)
    PHISHSCAN_ENRICHMENT_MODE=mock  -> Mock<X>Provider   (offline, fabricated)

with no third branch, no per-provider override, and — importantly — no
fallback from a real provider to a mock one. A real provider that fails
raises, `EnrichmentService` records the failure, and the evidence is absent;
it is never quietly backfilled with fabricated data. `tests/test_provider_composition.py`
asserts this holds for every provider, so adding one without wiring both
modes fails the suite rather than silently defaulting.

The mock detectors below are a separate matter and are *not* mode-dependent:
the semantic/graph/fusion models are unimplemented in this build regardless
of enrichment mode, which every investigation reports as `isMock: true`.
"""

from __future__ import annotations

from functools import lru_cache

from config.settings import get_settings
from providers.asn.client import RealAsnProvider
from providers.asn.interface import AsnProvider
from providers.asn.mock import MockAsnProvider
from providers.ct.crt_sh import RealCertificateTransparencyProvider
from providers.ct.interface import CertificateTransparencyProvider
from providers.ct.mock import MockCertificateTransparencyProvider
from providers.dns.interface import DnsProvider
from providers.dns.mock import MockDnsProvider
from providers.dns.resolver import RealDnsProvider
from providers.rdap.client import RealRdapProvider
from providers.rdap.interface import RdapProvider
from providers.rdap.mock import MockRdapProvider
from providers.tls.interface import TlsCertificateProvider
from providers.tls.live import RealTlsCertificateProvider
from providers.tls.mock import MockTlsCertificateProvider
from repositories.investigation_repository import (
    InMemoryInvestigationRepository,
    InvestigationRepository,
    SqliteInvestigationRepository,
)
from repositories.report_repository import (
    InMemoryReportRepository,
    ReportRepository,
    SqliteReportRepository,
)
from repositories.sqlite_store import SqliteStore
from services.detection.fusion import FusionDetector, MockFusionDetector
from services.detection.graph import GraphDetector, MockGraphDetector
from services.detection.semantic import MockSemanticDetector, SemanticDetector
from services.enrichment.service import EnrichmentService
from services.findings.engine import FindingEngine
from services.graph.builder import GraphBuilder
from services.graph.context import GraphContextCalculator
from services.investigation.orchestrator import InvestigationService
from services.report.builder import ReportBuilder
from services.report.pdf_renderer import PdfRenderer
from services.report.service import ReportService


@lru_cache
def get_dns_provider() -> DnsProvider:
    settings = get_settings()
    if settings.enrichment_mode == "real":
        return RealDnsProvider(timeout=settings.provider_timeout_seconds)
    return MockDnsProvider()


@lru_cache
def get_rdap_provider() -> RdapProvider:
    settings = get_settings()
    if settings.enrichment_mode == "real":
        return RealRdapProvider(timeout=settings.provider_timeout_seconds)
    return MockRdapProvider()


@lru_cache
def get_certificate_provider() -> CertificateTransparencyProvider:
    settings = get_settings()
    if settings.enrichment_mode == "real":
        return RealCertificateTransparencyProvider(
            request_timeout=settings.ct_request_timeout_seconds,
            max_attempts=settings.ct_max_attempts,
            time_budget=settings.ct_time_budget_seconds,
        )
    return MockCertificateTransparencyProvider()


@lru_cache
def get_asn_provider() -> AsnProvider:
    settings = get_settings()
    if settings.enrichment_mode == "real":
        return RealAsnProvider(timeout=settings.provider_timeout_seconds)
    return MockAsnProvider()


@lru_cache
def get_tls_provider() -> TlsCertificateProvider:
    settings = get_settings()
    if settings.enrichment_mode == "real":
        return RealTlsCertificateProvider(timeout=settings.provider_timeout_seconds)
    return MockTlsCertificateProvider()


@lru_cache
def get_enrichment_service() -> EnrichmentService:
    return EnrichmentService(
        dns_provider=get_dns_provider(),
        rdap_provider=get_rdap_provider(),
        certificate_provider=get_certificate_provider(),
        asn_provider=get_asn_provider(),
        tls_provider=get_tls_provider(),
    )


@lru_cache
def get_graph_builder() -> GraphBuilder:
    return GraphBuilder()


@lru_cache
def get_graph_context_calculator() -> GraphContextCalculator:
    return GraphContextCalculator()


@lru_cache
def get_semantic_detector() -> SemanticDetector:
    return MockSemanticDetector()


@lru_cache
def get_graph_detector() -> GraphDetector:
    return MockGraphDetector()


@lru_cache
def get_fusion_detector() -> FusionDetector:
    return MockFusionDetector()


@lru_cache
def get_finding_engine() -> FindingEngine:
    return FindingEngine()


@lru_cache
def get_sqlite_store() -> SqliteStore:
    """One store, shared by both repositories, so they live in a single file
    and a single connection policy — see `repositories/sqlite_store.py`."""
    return SqliteStore(get_settings().persistence_path)


@lru_cache
def get_investigation_repository() -> InvestigationRepository:
    """Durable by default (`PHISHSCAN_PERSISTENCE=sqlite`); in-memory when
    explicitly configured that way."""
    if get_settings().persistence == "memory":
        return InMemoryInvestigationRepository()
    return SqliteInvestigationRepository(get_sqlite_store())


@lru_cache
def get_investigation_service() -> InvestigationService:
    return InvestigationService(
        enrichment_service=get_enrichment_service(),
        graph_builder=get_graph_builder(),
        graph_context_calculator=get_graph_context_calculator(),
        semantic_detector=get_semantic_detector(),
        graph_detector=get_graph_detector(),
        fusion_detector=get_fusion_detector(),
        finding_engine=get_finding_engine(),
        repository=get_investigation_repository(),
    )


@lru_cache
def get_report_repository() -> ReportRepository:
    """Same persistence policy as `get_investigation_repository`."""
    if get_settings().persistence == "memory":
        return InMemoryReportRepository()
    return SqliteReportRepository(get_sqlite_store())


@lru_cache
def get_report_builder() -> ReportBuilder:
    return ReportBuilder()


@lru_cache
def get_pdf_renderer() -> PdfRenderer:
    return PdfRenderer()


@lru_cache
def get_report_service() -> ReportService:
    return ReportService(
        investigation_service=get_investigation_service(),
        report_builder=get_report_builder(),
        report_repository=get_report_repository(),
        pdf_renderer=get_pdf_renderer(),
    )


async def close_providers() -> None:
    """Release resources (HTTP clients) held by whichever real providers are active.

    A no-op in the default mock configuration — mock providers hold nothing
    to close. Called once from `app.main`'s lifespan shutdown.
    """
    for provider in (get_rdap_provider(), get_certificate_provider()):
        aclose = getattr(provider, "aclose", None)
        if aclose is not None:
            await aclose()
