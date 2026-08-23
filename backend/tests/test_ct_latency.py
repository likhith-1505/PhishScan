"""Part B — crt.sh latency hardening.

Everything here runs against `httpx.MockTransport` (never a real network)
and uses small, fast timeout/budget values so the suite itself stays quick
— these are about *behavior* under latency/failure, not actually waiting
out real-world timeouts.
"""

from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime

import httpx
import pytest

from providers.ct.crt_sh import RealCrtShCertificateTransparencyProvider
from providers.errors import ProviderError, ProviderErrorCode
from utils.clock import FixedClock

_NOW = datetime(2026, 1, 1, tzinfo=UTC)

_VALID_ENTRY = [
    {
        "id": 1,
        "issuer_name": "CA",
        "common_name": "example.com",
        "name_value": "example.com",
        "entry_timestamp": "2025-06-01T00:00:00",
        "not_before": "2025-06-01T00:00:00",
        "not_after": "2026-06-01T00:00:00",
    }
]


def _make_provider(handler, **overrides: object) -> RealCrtShCertificateTransparencyProvider:
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    defaults: dict[str, object] = {
        "http_client": client,
        "clock": FixedClock(_NOW),
        "request_timeout": 0.5,
        "max_attempts": 2,
        "time_budget": 2.0,
        "retry_backoff_seconds": 0.01,
    }
    defaults.update(overrides)
    return RealCrtShCertificateTransparencyProvider(**defaults)  # type: ignore[arg-type]


class TestSuccessfulResponse:
    async def test_first_attempt_success(self) -> None:
        calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(200, json=_VALID_ENTRY)

        provider = _make_provider(handler)
        result = await provider.lookup("example.com")

        assert result.certificate is not None
        assert calls == 1
        await provider.aclose()


class TestTransientFailureThenSuccess:
    async def test_502_then_200_succeeds_on_retry(self) -> None:
        calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            if calls == 1:
                return httpx.Response(502, text="Bad Gateway")
            return httpx.Response(200, json=_VALID_ENTRY)

        provider = _make_provider(handler)
        result = await provider.lookup("example.com")

        assert result.certificate is not None
        assert calls == 2
        await provider.aclose()

    async def test_500_is_not_retried(self) -> None:
        """500 (Internal Server Error) is deliberately outside the narrow
        retryable set — see providers.http.NARROW_RETRYABLE_STATUSES."""
        calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(500, text="Internal Server Error")

        provider = _make_provider(handler)
        with pytest.raises(ProviderError) as exc_info:
            await provider.lookup("example.com")

        assert exc_info.value.code == ProviderErrorCode.CT_UNAVAILABLE
        assert calls == 1
        await provider.aclose()


class TestRepeatedTransientFailure:
    async def test_exhausting_all_attempts_raises_ct_unavailable(self) -> None:
        calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(503, text="Service Unavailable")

        provider = _make_provider(handler, max_attempts=3)
        with pytest.raises(ProviderError) as exc_info:
            await provider.lookup("example.com")

        assert exc_info.value.code == ProviderErrorCode.CT_UNAVAILABLE
        assert calls == 3
        await provider.aclose()


class TestRequestTimeout:
    async def test_every_attempt_timing_out_raises_ct_timeout(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.TimeoutException("timed out")

        provider = _make_provider(handler)
        with pytest.raises(ProviderError) as exc_info:
            await provider.lookup("example.com")

        assert exc_info.value.code == ProviderErrorCode.CT_TIMEOUT
        await provider.aclose()


class TestConnectionFailure:
    async def test_connection_error_raises_ct_timeout(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("connection refused")

        provider = _make_provider(handler)
        with pytest.raises(ProviderError) as exc_info:
            await provider.lookup("example.com")

        assert exc_info.value.code == ProviderErrorCode.CT_TIMEOUT
        await provider.aclose()


class TestMalformedResponse:
    async def test_non_json_response_raises_invalid_response(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=b"<html>not json</html>")

        provider = _make_provider(handler)
        with pytest.raises(ProviderError) as exc_info:
            await provider.lookup("example.com")

        assert exc_info.value.code == ProviderErrorCode.CT_INVALID_RESPONSE
        await provider.aclose()


class TestTotalBudgetExceeded:
    async def test_budget_is_a_hard_ceiling_even_if_attempts_would_run_longer(self) -> None:
        """A handler that's simply slow (not erroring, not timing out per-
        request) but would, across attempts + backoff, run past the overall
        budget — `asyncio.wait_for` must cut it off regardless."""

        async def slow_handler(request: httpx.Request) -> httpx.Response:
            await asyncio.sleep(0.3)
            return httpx.Response(502, text="Bad Gateway")

        client = httpx.AsyncClient(transport=httpx.MockTransport(slow_handler))
        provider = RealCrtShCertificateTransparencyProvider(
            http_client=client,
            clock=FixedClock(_NOW),
            request_timeout=1.0,  # generous per-request timeout...
            max_attempts=5,  # ...with enough attempts that, uncapped, this would run long...
            time_budget=0.5,  # ...but the overall budget is much tighter.
            retry_backoff_seconds=0.05,
        )

        started = time.monotonic()
        with pytest.raises(ProviderError) as exc_info:
            await provider.lookup("example.com")
        elapsed = time.monotonic() - started

        assert exc_info.value.code == ProviderErrorCode.CT_TIMEOUT
        # Generous margin over the 0.5s budget to absorb test-runner jitter
        # — the point is "nowhere near 5 * 1.0s", not exact timing.
        assert elapsed < 2.0
        await provider.aclose()

    async def test_worst_case_latency_is_bounded_by_the_configured_budget(self) -> None:
        def always_slow(request: httpx.Request) -> httpx.Response:
            raise httpx.TimeoutException("timed out")

        provider = _make_provider(always_slow, request_timeout=5.0, max_attempts=3, time_budget=1.0)

        started = time.monotonic()
        with pytest.raises(ProviderError):
            await provider.lookup("example.com")
        elapsed = time.monotonic() - started

        assert elapsed < 1.5  # budget (1.0s) plus a small margin, nowhere near 3 * 5.0s = 15s

        await provider.aclose()


class TestGracefulDegradation:
    async def test_ct_failure_is_non_fatal_when_run_through_enrichment_service(self) -> None:
        from services.enrichment.service import EnrichmentService
        from tests.fixtures.simulated.asn_provider import MockAsnProvider
        from tests.fixtures.simulated.dns_provider import MockDnsProvider
        from tests.fixtures.simulated.rdap_provider import MockRdapProvider
        from tests.fixtures.simulated.tls_provider import MockTlsCertificateProvider

        def failing_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.TimeoutException("timed out")

        ct_provider = _make_provider(failing_handler)
        service = EnrichmentService(
            dns_provider=MockDnsProvider(),
            rdap_provider=MockRdapProvider(),
            certificate_provider=ct_provider,
            asn_provider=MockAsnProvider(),
            tls_provider=MockTlsCertificateProvider(),
        )

        result = await service.enrich("example.com")

        assert result.certificate_transparency is None
        assert result.dns is not None
        assert result.rdap is not None
        assert result.asn is not None
        await ct_provider.aclose()


class TestEndToEndResilience:
    """Part B.24 — DNS + RDAP succeed, CT fails/times out, ASN still runs
    from DNS's resolved IP, the graph still builds, and the investigation
    still completes end to end through the real orchestrator."""

    async def test_investigation_completes_when_only_ct_fails(self) -> None:
        from repositories.investigation_repository import InMemoryInvestigationRepository
        from services.detection.fusion import WeightedFusion
        from services.detection.graph import StructuralGraphDetector
        from services.detection.semantic import LexicalSemanticDetector
        from services.enrichment.service import EnrichmentService
        from services.findings.engine import FindingEngine
        from services.graph.builder import GraphBuilder
        from services.graph.context import GraphContextCalculator
        from services.investigation.orchestrator import InvestigationService
        from tests.fixtures.simulated.asn_provider import MockAsnProvider
        from tests.fixtures.simulated.dns_provider import MockDnsProvider
        from tests.fixtures.simulated.rdap_provider import MockRdapProvider
        from tests.fixtures.simulated.tls_provider import MockTlsCertificateProvider

        def failing_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.TimeoutException("timed out")

        ct_provider = _make_provider(failing_handler)
        enrichment_service = EnrichmentService(
            dns_provider=MockDnsProvider(),
            rdap_provider=MockRdapProvider(),
            certificate_provider=ct_provider,
            asn_provider=MockAsnProvider(),
            tls_provider=MockTlsCertificateProvider(),
        )
        investigation_service = InvestigationService(
            enrichment_service=enrichment_service,
            graph_builder=GraphBuilder(clock=FixedClock(_NOW)),
            graph_context_calculator=GraphContextCalculator(),
            semantic_detector=LexicalSemanticDetector(),
            graph_detector=StructuralGraphDetector(),
            fusion_detector=WeightedFusion(),
            finding_engine=FindingEngine(),
            repository=InMemoryInvestigationRepository(),
            clock=FixedClock(_NOW),
        )

        started = time.monotonic()
        result = await investigation_service.investigate("https://example.com")
        elapsed = time.monotonic() - started

        assert result.status.value == "completed"
        # CT failed, so there is no CT certificate — and nothing else was
        # promoted into its place. `result.certificate` is a *live TLS*
        # observation and is deliberately unaffected by a CT outage; the two
        # are separate evidence (see providers/tls/live.py).
        assert result.certificate_transparency_certificate is None
        assert result.infrastructure.ip_address is not None  # DNS-derived data still present
        assert result.infrastructure.registrar is not None  # RDAP-derived data still present
        assert result.infrastructure.asn is not None  # ASN still ran from DNS's IP
        assert any(n.type.value == "ip" for n in result.infrastructure_graph.nodes)
        # No certificate node attributed to CT — the failed provider
        # contributed nothing rather than something invented. A live-TLS
        # certificate node may legitimately still be present; it is separate
        # evidence from a separate provider.
        assert not any(
            n.provenance.source.value == "certificate_transparency"
            for n in result.infrastructure_graph.nodes
        )
        # CT's own budget (2.0s in _make_provider's defaults) bounds how much
        # it can add — nowhere near the ~20s this used to take.
        assert elapsed < 3.0
