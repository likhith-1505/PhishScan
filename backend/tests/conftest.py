from __future__ import annotations

import os

# Must be set before anything imports `config.settings`, whose `get_settings`
# is `lru_cache`d and reads the environment on first call. The suite runs
# against process-local repositories: tests must not write a SQLite file,
# and must not inherit state from a previous run. Production defaults to
# `sqlite` — see `Settings.persistence`.
os.environ.setdefault("PHISHSCAN_PERSISTENCE", "memory")

from datetime import UTC, datetime  # noqa: E402

import pytest  # noqa: E402

from providers.asn.mock import MockAsnProvider
from providers.ct.mock import MockCertificateTransparencyProvider
from providers.dns.mock import MockDnsProvider
from providers.rdap.mock import MockRdapProvider
from repositories.investigation_repository import InMemoryInvestigationRepository
from services.detection.fusion import MockFusionDetector
from services.detection.graph import MockGraphDetector
from services.detection.semantic import MockSemanticDetector
from services.enrichment.service import EnrichmentService
from services.findings.engine import FindingEngine
from services.graph.builder import GraphBuilder
from services.graph.context import GraphContextCalculator
from services.investigation.orchestrator import InvestigationService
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
    )


@pytest.fixture
def investigation_service(enrichment_service: EnrichmentService, fixed_clock: FixedClock) -> InvestigationService:
    return InvestigationService(
        enrichment_service=enrichment_service,
        graph_builder=GraphBuilder(clock=fixed_clock),
        graph_context_calculator=GraphContextCalculator(),
        semantic_detector=MockSemanticDetector(),
        graph_detector=MockGraphDetector(),
        fusion_detector=MockFusionDetector(),
        finding_engine=FindingEngine(),
        repository=InMemoryInvestigationRepository(),
        clock=fixed_clock,
    )


# Domains chosen to reliably exercise each branch of the mock profile logic
# (see mocks/profile.py) — kept in one place so tests read the same story.
PHISHING_HOSTNAME = "secure-paypal-verify-account.xyz"
LEGITIMATE_HOSTNAME = "wikipedia.org"
