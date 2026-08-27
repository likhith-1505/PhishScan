"""Cancellation and task-lifecycle guarantees for the investigation pipeline.

The pipeline is a single synchronous pass with no resume path, so anything it
starts has to be accounted for when the pass is abandoned partway through — a
server shutdown, a request timeout, a caller dropping the await. Two failures
this locks down:

  * `EnrichmentService.enrich` schedules every provider call as a task. If it
    is cancelled after DNS but before it has awaited RDAP/CT/ASN/live-TLS,
    those tasks must not keep running against rate-limited third-party
    services for an investigation nobody is waiting on.

  * `InvestigationService.investigate` creates a `RUNNING` tracking record
    before enrichment. If the run is cancelled, that record must not stay
    `RUNNING` forever — in history it would be indistinguishable from one
    still in progress, and nothing will ever move it on.

  * Once a result exists and its "record this as completed" write has
    started, a cancellation landing during that write must not let a
    second, competing "record it as failed" write race it for which one
    persists. `SqliteInvestigationRepository` performs its writes via
    `asyncio.to_thread`, which does not stop the underlying write when the
    coroutine awaiting it is cancelled — a plain, unshielded `await` there
    would let the two writes race, and whichever committed last would
    silently decide whether a real, complete result or a bare "interrupted"
    record is what a later read returns.
"""

from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime

import pytest

from domain.investigation.enums import InvestigationStatus
from domain.investigation.models import Investigation
from repositories.investigation_repository import (
    InMemoryInvestigationRepository,
    InvestigationRepository,
)
from services.detection.fusion import WeightedFusion
from services.detection.graph import StructuralGraphDetector
from services.detection.semantic import LexicalSemanticDetector
from services.enrichment.service import EnrichmentService
from services.findings.engine import FindingEngine
from services.graph.builder import GraphBuilder
from services.graph.context import GraphContextCalculator
from services.investigation.orchestrator import InvestigationService
from tests.fixtures.simulated.asn_provider import MockAsnProvider
from tests.fixtures.simulated.ct_provider import MockCertificateTransparencyProvider
from tests.fixtures.simulated.dns_provider import MockDnsProvider
from tests.fixtures.simulated.rdap_provider import MockRdapProvider
from tests.fixtures.simulated.tls_provider import MockTlsCertificateProvider
from utils.clock import FixedClock

CLOCK = FixedClock(datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC))


class _Recorder:
    """Records whether each wrapped provider call finished or was cancelled."""

    def __init__(self) -> None:
        self.outcomes: list[str] = []

    def completed(self) -> list[str]:
        return [o for o in self.outcomes if not o.startswith("cancelled:")]

    def cancelled(self) -> list[str]:
        return [o.removeprefix("cancelled:") for o in self.outcomes if o.startswith("cancelled:")]


def _slow_dns(recorder: _Recorder, delay: float) -> MockDnsProvider:
    class SlowDns(MockDnsProvider):
        async def lookup(self, hostname: str):  # type: ignore[no-untyped-def]
            try:
                await asyncio.sleep(delay)
                result = await super().lookup(hostname)
                recorder.outcomes.append("dns")
                return result
            except asyncio.CancelledError:
                recorder.outcomes.append("cancelled:dns")
                raise

    return SlowDns(clock=CLOCK)


def _slow_rdap(recorder: _Recorder, delay: float) -> MockRdapProvider:
    class SlowRdap(MockRdapProvider):
        async def lookup(self, hostname: str):  # type: ignore[no-untyped-def]
            try:
                await asyncio.sleep(delay)
                result = await super().lookup(hostname)
                recorder.outcomes.append("rdap")
                return result
            except asyncio.CancelledError:
                recorder.outcomes.append("cancelled:rdap")
                raise

    return SlowRdap(clock=CLOCK)


def _slow_ct(recorder: _Recorder, delay: float) -> MockCertificateTransparencyProvider:
    class SlowCt(MockCertificateTransparencyProvider):
        async def lookup(self, hostname: str):  # type: ignore[no-untyped-def]
            try:
                await asyncio.sleep(delay)
                result = await super().lookup(hostname)
                recorder.outcomes.append("ct")
                return result
            except asyncio.CancelledError:
                recorder.outcomes.append("cancelled:ct")
                raise

    return SlowCt(clock=CLOCK)


def _slow_asn(recorder: _Recorder, delay: float) -> MockAsnProvider:
    class SlowAsn(MockAsnProvider):
        async def lookup(self, ip_address: str):  # type: ignore[no-untyped-def]
            try:
                await asyncio.sleep(delay)
                result = await super().lookup(ip_address)
                recorder.outcomes.append("asn")
                return result
            except asyncio.CancelledError:
                recorder.outcomes.append("cancelled:asn")
                raise

    return SlowAsn(clock=CLOCK)


def _slow_tls(recorder: _Recorder, delay: float) -> MockTlsCertificateProvider:
    class SlowTls(MockTlsCertificateProvider):
        async def inspect(self, hostname: str, ip_addresses: list[str]):  # type: ignore[no-untyped-def]
            try:
                await asyncio.sleep(delay)
                result = await super().inspect(hostname, ip_addresses)
                recorder.outcomes.append("tls")
                return result
            except asyncio.CancelledError:
                recorder.outcomes.append("cancelled:tls")
                raise

    return SlowTls(clock=CLOCK)


def _enrichment(recorder: _Recorder) -> EnrichmentService:
    # DNS resolves fast; the other four take long enough that a cancel landing
    # after DNS but before `enrich` has awaited them exercises the orphan
    # window: RDAP/CT are cleaned up by the gather that is awaiting them, but
    # ASN/live-TLS (created before that gather, awaited only by a later one)
    # are what a bare `create_task` would leak.
    return EnrichmentService(
        dns_provider=_slow_dns(recorder, 0.05),
        rdap_provider=_slow_rdap(recorder, 0.60),
        certificate_provider=_slow_ct(recorder, 0.60),
        asn_provider=_slow_asn(recorder, 0.30),
        tls_provider=_slow_tls(recorder, 0.30),
    )


def _service(enrichment: EnrichmentService, repository: InMemoryInvestigationRepository) -> InvestigationService:
    return InvestigationService(
        enrichment_service=enrichment,
        graph_builder=GraphBuilder(clock=CLOCK),
        graph_context_calculator=GraphContextCalculator(),
        semantic_detector=LexicalSemanticDetector(),
        graph_detector=StructuralGraphDetector(),
        fusion_detector=WeightedFusion(),
        finding_engine=FindingEngine(),
        repository=repository,
        clock=CLOCK,
    )


class TestEnrichmentCancellation:
    async def test_sibling_provider_tasks_do_not_outlive_a_cancelled_enrich(self) -> None:
        recorder = _Recorder()
        enrichment = _enrichment(recorder)

        task = asyncio.create_task(enrichment.enrich("wikipedia.org"))
        # DNS resolves at ~0.05s, so ASN and live TLS have been scheduled;
        # RDAP/CT answer at ~0.60s, so `enrich` is parked on the gather that
        # awaits them and has not yet reached the one that awaits ASN/TLS.
        await asyncio.sleep(0.15)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        # Longer than every remaining provider delay: a leaked task would
        # have recorded a completion by now.
        await asyncio.sleep(0.8)

        assert recorder.completed() == ["dns"]
        assert set(recorder.cancelled()) == {"rdap", "ct", "asn", "tls"}
        pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task() and not t.done()]
        assert pending == []

    async def test_cancel_during_dns_cancels_every_scheduled_provider(self) -> None:
        recorder = _Recorder()
        enrichment = _enrichment(recorder)

        task = asyncio.create_task(enrichment.enrich("wikipedia.org"))
        await asyncio.sleep(0.01)  # nothing has resolved yet
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.sleep(0.8)

        assert recorder.completed() == []
        assert set(recorder.cancelled()) == {"dns", "rdap", "ct"}

    async def test_uncancelled_enrich_is_unaffected(self) -> None:
        recorder = _Recorder()
        result = await _enrichment(recorder).enrich("wikipedia.org")
        assert result.dns is not None
        assert result.rdap is not None
        assert result.certificate_transparency is not None
        assert result.live_tls is not None
        assert result.asn_coverage.successful
        assert set(recorder.completed()) == {"dns", "rdap", "ct", "asn", "tls"}
        assert recorder.cancelled() == []


class TestInvestigationCancellation:
    async def test_cancelled_investigation_is_not_left_running(self) -> None:
        repository = InMemoryInvestigationRepository()
        service = _service(_enrichment(_Recorder()), repository)

        task = asyncio.create_task(service.investigate("https://wikipedia.org"))
        await asyncio.sleep(0.15)  # past DNS, inside enrichment
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.sleep(0.4)

        tracked = await repository.list()
        assert len(tracked) == 1
        record = tracked[0]
        assert record.status is InvestigationStatus.FAILED
        assert record.status is not InvestigationStatus.RUNNING
        assert record.completed_at is not None
        assert record.result is None
        assert record.error_message == "The investigation was interrupted before it completed."

    async def test_cancellation_still_propagates_to_the_caller(self) -> None:
        service = _service(_enrichment(_Recorder()), InMemoryInvestigationRepository())
        task = asyncio.create_task(service.investigate("https://wikipedia.org"))
        await asyncio.sleep(0.15)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task


class _SlowCompletedWriteRepository(InvestigationRepository):
    """Models `SqliteInvestigationRepository`'s real threading shape exactly:
    the mutation happens *inside* the function handed to `asyncio.to_thread`,
    so — like a real SQLite write — cancelling the coroutine awaiting it
    cannot stop it once the underlying thread has picked it up. A `COMPLETED`
    write additionally sleeps, widening the window in which a cancellation
    can land while it is still in flight, which is exactly the window
    `SqliteStore`'s `busy_timeout=10000` can widen for real under write
    contention.
    """

    def __init__(self, *, completed_write_delay: float) -> None:
        self._completed_write_delay = completed_write_delay
        self._store: dict[str, Investigation] = {}
        self.write_log: list[str] = []

    async def create(self, investigation: Investigation) -> Investigation:
        def work() -> None:
            self._store[investigation.id] = investigation
            self.write_log.append(f"create:{investigation.status.value}")

        await asyncio.to_thread(work)
        return investigation

    async def update(self, investigation: Investigation) -> Investigation:
        def work() -> None:
            if investigation.status is InvestigationStatus.COMPLETED:
                time.sleep(self._completed_write_delay)
            self._store[investigation.id] = investigation
            self.write_log.append(f"update:{investigation.status.value}")

        await asyncio.to_thread(work)
        return investigation

    async def get(self, investigation_id: str) -> Investigation | None:
        return self._store.get(investigation_id)

    async def list(self) -> list[Investigation]:
        return list(self._store.values())


class TestCompletedResultSurvivesACancellationRaceAtPersistence:
    async def test_cancellation_during_the_final_write_does_not_downgrade_a_completed_result(self) -> None:
        # Fast providers — no artificial delay — so the pipeline reaches the
        # final persistence write almost immediately, and the repository's
        # own (slow) write is what creates the race window.
        repository = _SlowCompletedWriteRepository(completed_write_delay=0.3)
        service = _service(_enrichment(_Recorder()), repository)  # type: ignore[arg-type]

        task = asyncio.create_task(service.investigate("https://wikipedia.org"))
        # Providers here are still the slow ones from `_enrichment` (DNS at
        # 0.05s is the fastest), so wait past DNS/RDAP/CT/ASN/TLS before
        # cancelling — the point of this test is the *persistence* race, not
        # the provider-cancellation one already covered above.
        await asyncio.sleep(0.65)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        # Longer than the write delay: let the in-flight completed write land.
        await asyncio.sleep(0.5)

        # Exactly one `update` call ever happened — the fix waits for the
        # completed write already in flight rather than starting a second,
        # competing "failed" write.
        assert repository.write_log == ["create:running", "update:completed"]

        tracked = await repository.list()
        assert len(tracked) == 1
        record = tracked[0]
        assert record.status is InvestigationStatus.COMPLETED
        assert record.result is not None
        assert record.error_message is None
