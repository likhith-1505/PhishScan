from __future__ import annotations

import os

# Must be set before anything imports `config.settings`, whose `get_settings`
# is `lru_cache`d and reads the environment on first call. The suite runs
# against process-local repositories: tests must not write a SQLite file,
# and must not inherit state from a previous run. Production defaults to
# `sqlite` — see `Settings.persistence`.
os.environ.setdefault("PHISHSCAN_PERSISTENCE", "memory")

from collections.abc import Iterator  # noqa: E402
from datetime import UTC, datetime  # noqa: E402

import pytest  # noqa: E402

from domain.infrastructure.provenance import EvidenceProvenance, EvidenceSource, EvidenceStatus
from repositories.investigation_repository import InMemoryInvestigationRepository
from repositories.report_repository import InMemoryReportRepository
from services.detection.fusion import WeightedFusion
from services.detection.graph import StructuralGraphDetector
from services.detection.semantic import LexicalSemanticDetector
from services.enrichment.service import EnrichmentService
from services.findings.engine import FindingEngine
from services.graph.builder import GraphBuilder
from services.graph.context import GraphContextCalculator
from services.investigation.orchestrator import InvestigationService
from services.report.builder import ReportBuilder
from services.report.pdf_renderer import PdfRenderer
from services.report.service import ReportService
from tests.fixtures.simulated.asn_provider import MockAsnProvider
from tests.fixtures.simulated.ct_provider import MockCertificateTransparencyProvider
from tests.fixtures.simulated.dns_provider import MockDnsProvider
from tests.fixtures.simulated.rdap_provider import MockRdapProvider
from tests.fixtures.simulated.tls_provider import MockTlsCertificateProvider
from utils.clock import FixedClock


@pytest.fixture
def fixed_clock() -> FixedClock:
    return FixedClock(datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC))


@pytest.fixture
def enrichment_service(fixed_clock: FixedClock) -> EnrichmentService:
    return EnrichmentService(
        dns_provider=MockDnsProvider(),
        rdap_provider=MockRdapProvider(clock=fixed_clock),
        certificate_provider=MockCertificateTransparencyProvider(clock=fixed_clock),
        asn_provider=MockAsnProvider(),
        tls_provider=MockTlsCertificateProvider(clock=fixed_clock),
    )


@pytest.fixture
def investigation_service(enrichment_service: EnrichmentService, fixed_clock: FixedClock) -> InvestigationService:
    return InvestigationService(
        enrichment_service=enrichment_service,
        graph_builder=GraphBuilder(clock=fixed_clock),
        graph_context_calculator=GraphContextCalculator(),
        semantic_detector=LexicalSemanticDetector(),
        graph_detector=StructuralGraphDetector(),
        fusion_detector=WeightedFusion(),
        finding_engine=FindingEngine(),
        repository=InMemoryInvestigationRepository(),
        clock=fixed_clock,
    )


# Domains chosen to reliably exercise each branch of the mock profile logic
# (see mocks/profile.py) — kept in one place so tests read the same story.
PHISHING_HOSTNAME = "secure-paypal-verify-account.xyz"
LEGITIMATE_HOSTNAME = "wikipedia.org"


# Provenance for hand-built graph fixtures whose subject is graph *shape*
# (context maths, comparison diffing, report layout) rather than where the
# evidence came from. Tests that are genuinely about provenance construct
# their own rather than reaching for this — see `test_graph_provenance.py`.
TEST_PROVENANCE = EvidenceProvenance(
    source=EvidenceSource.DNS,
    status=EvidenceStatus.OBSERVED,
    provider="dns_resolver",
)


@pytest.fixture(autouse=True)
def _never_touch_the_network(request: pytest.FixtureRequest) -> Iterator[None]:
    """Point the FastAPI app's provider graph at the simulated providers.

    The composition root now returns live providers unconditionally — the
    `PHISHSCAN_ENRICHMENT_MODE=mock` switch that used to make the whole
    application serve fabricated data is gone. That is the point of the purge,
    but it also means any test exercising the app through `TestClient` would
    make real DNS, RDAP, TLS and crt.sh calls, so the suite would depend on the
    network and on crt.sh being up.

    Injecting the simulated providers here is the explicitly-test-only wiring
    the architecture asks for: production picks real providers with no branch,
    and tests override the dependency graph from the outside. Autouse so a new
    API test cannot accidentally reach the internet by forgetting it.
    """
    from app.dependencies import (
        get_asn_provider,
        get_certificate_provider,
        get_dns_provider,
        get_enrichment_service,
        get_rdap_provider,
        get_tls_provider,
    )
    from app.main import app
    from services.enrichment.service import EnrichmentService
    from tests.fixtures.simulated.asn_provider import MockAsnProvider
    from tests.fixtures.simulated.ct_provider import MockCertificateTransparencyProvider
    from tests.fixtures.simulated.dns_provider import MockDnsProvider
    from tests.fixtures.simulated.rdap_provider import MockRdapProvider
    from tests.fixtures.simulated.tls_provider import MockTlsCertificateProvider

    simulated = EnrichmentService(
        dns_provider=MockDnsProvider(),
        rdap_provider=MockRdapProvider(),
        certificate_provider=MockCertificateTransparencyProvider(),
        asn_provider=MockAsnProvider(),
        tls_provider=MockTlsCertificateProvider(),
    )
    overrides = {
        get_dns_provider: MockDnsProvider,
        get_rdap_provider: MockRdapProvider,
        get_certificate_provider: MockCertificateTransparencyProvider,
        get_asn_provider: MockAsnProvider,
        get_tls_provider: MockTlsCertificateProvider,
        get_enrichment_service: lambda: simulated,
    }
    for key, value in overrides.items():
        app.dependency_overrides.setdefault(key, value)
    # The investigation service is `lru_cache`d and captured the real
    # enrichment service at first construction, so the cache has to be cleared
    # for the override to take effect.
    from app.dependencies import get_investigation_service, get_report_service

    get_investigation_service.cache_clear()
    get_report_service.cache_clear()
    app.dependency_overrides.setdefault(
        get_investigation_service,
        lambda: _simulated_investigation_service(simulated),
    )
    # `get_report_service` calls `get_investigation_service()` directly rather
    # than through FastAPI's DI, so overriding the latter alone leaves reports
    # pointing at a different repository than the investigations they describe.
    app.dependency_overrides.setdefault(
        get_report_service,
        lambda: ReportService(
            investigation_service=_simulated_investigation_service(simulated),  # type: ignore[arg-type]
            report_builder=ReportBuilder(),
            report_repository=_simulated_report_repository(simulated),
            pdf_renderer=PdfRenderer(),
        ),
    )
    try:
        yield
    finally:
        for key in overrides:
            app.dependency_overrides.pop(key, None)
        app.dependency_overrides.pop(get_investigation_service, None)
        app.dependency_overrides.pop(get_report_service, None)
        _SIMULATED_SERVICE_CACHE.clear()
        _SIMULATED_REPORT_REPOS.clear()
        get_investigation_service.cache_clear()
        get_report_service.cache_clear()


_SIMULATED_SERVICE_CACHE: dict[int, object] = {}
_SIMULATED_REPORT_REPOS: dict[int, InMemoryReportRepository] = {}


def _simulated_report_repository(enrichment: object) -> InMemoryReportRepository:
    key = id(enrichment)
    repo = _SIMULATED_REPORT_REPOS.get(key)
    if repo is None:
        repo = InMemoryReportRepository()
        _SIMULATED_REPORT_REPOS[key] = repo
    return repo


def _simulated_investigation_service(enrichment: object) -> object:
    """One service per simulated enrichment instance, so state persists across
    requests within a test (history, reports) but never across tests."""
    key = id(enrichment)
    cached = _SIMULATED_SERVICE_CACHE.get(key)
    if cached is None:
        cached = InvestigationService(
            enrichment_service=enrichment,  # type: ignore[arg-type]
            graph_builder=GraphBuilder(),
            graph_context_calculator=GraphContextCalculator(),
            semantic_detector=LexicalSemanticDetector(),
            graph_detector=StructuralGraphDetector(),
            fusion_detector=WeightedFusion(),
            finding_engine=FindingEngine(),
            repository=InMemoryInvestigationRepository(),
        )
        _SIMULATED_SERVICE_CACHE[key] = cached
    return cached
