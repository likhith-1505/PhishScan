"""`LiveEnrichmentGraphProvider` wired against the same mock providers every
other provider-facing test in this project uses — no real network access.
See `services/graph/live_graph_provider.py`'s docstring for the historical-
mismatch limitation this test also demonstrates directly.
"""

from __future__ import annotations

from datetime import UTC, datetime

from services.enrichment.service import EnrichmentService
from services.graph.builder import GraphBuilder
from services.graph.live_graph_provider import LiveEnrichmentGraphProvider
from tests.fixtures.simulated.asn_provider import MockAsnProvider
from tests.fixtures.simulated.ct_provider import MockCertificateTransparencyProvider
from tests.fixtures.simulated.dns_provider import MockDnsProvider
from tests.fixtures.simulated.rdap_provider import MockRdapProvider
from tests.fixtures.simulated.tls_provider import MockTlsCertificateProvider
from utils.clock import FixedClock

_NOW = datetime(2026, 1, 1, tzinfo=UTC)
_HISTORICAL = datetime(2015, 1, 1, tzinfo=UTC)


def _mock_enrichment_service() -> EnrichmentService:
    clock = FixedClock(_NOW)
    return EnrichmentService(
        dns_provider=MockDnsProvider(clock=clock),
        rdap_provider=MockRdapProvider(clock=clock),
        certificate_provider=MockCertificateTransparencyProvider(clock=clock),
        asn_provider=MockAsnProvider(clock=clock),
        tls_provider=MockTlsCertificateProvider(clock=clock),
    )


def _provider() -> LiveEnrichmentGraphProvider:
    # A fixed clock on the GraphBuilder too — see GraphBuilder's own
    # `first_seen = self._clock.now()` — so this test is deterministic
    # rather than racing the real system clock across two calls.
    return LiveEnrichmentGraphProvider(_mock_enrichment_service(), GraphBuilder(clock=FixedClock(_NOW)))


class TestLiveEnrichmentGraphProvider:
    def test_builds_a_graph_from_enrichment(self) -> None:
        provider = _provider()

        graph = provider.get_graph("example.com", _NOW)

        assert graph is not None
        assert any(n.is_subject for n in graph.nodes)

    def test_reference_time_has_no_effect_on_what_gets_fetched(self) -> None:
        """Documented in the module's docstring: this provider can only
        ever describe "now" — passing a wildly different reference_time
        changes nothing about the graph it returns."""
        provider = _provider()

        graph_now = provider.get_graph("example.com", _NOW)
        graph_historical = provider.get_graph("example.com", _HISTORICAL)

        assert graph_now == graph_historical

    def test_every_node_first_seen_is_today_not_the_requested_historical_time(self) -> None:
        """The concrete demonstration of the historical-enrichment
        limitation: every node's `first_seen` reflects when this lookup
        actually ran, so a `graph_at_time` filter applied against a genuinely
        historical `reference_time` will exclude it — see
        `ml.dataset.temporal.graph_at_time` and this module's docstring."""
        provider = _provider()

        graph = provider.get_graph("example.com", _HISTORICAL)

        assert graph is not None
        subject = next(n for n in graph.nodes if n.is_subject)
        assert subject.first_seen == _NOW
        assert subject.first_seen > _HISTORICAL
