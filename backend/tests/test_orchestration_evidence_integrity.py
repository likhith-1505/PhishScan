"""Orchestration-level evidence integrity: what the pipeline must preserve.

These are about the layer that *combines* provider results, not about any
individual provider. Three properties:

  * A stage rollup never characterises the stage more favourably than the
    per-address/per-service rows it is a rollup of.
  * Provider outcomes stay distinguishable end-to-end — `failed`, `empty` and
    `ok` never collapse into each other on the way to the API.
  * A store that cannot work says so at construction rather than at the first
    write.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from domain.infrastructure.models import DnsRecord
from domain.investigation.diagnostics import ProviderStatus
from providers.asn.interface import AsnProvider, AsnResult
from providers.ct.interface import (
    CertificateTransparencyProvider,
    CertificateTransparencyResult,
    CertificateTransparencyStatus,
)
from providers.dns.interface import DnsLookupResult, DnsProvider
from providers.errors import ProviderError, ProviderErrorCode
from providers.source import EnrichmentSource
from providers.tls.interface import TlsCertificateProvider, TlsInspectionResult
from repositories.sqlite_store import SqliteStore
from services.enrichment.service import EnrichmentService
from tests.fixtures.simulated.asn_provider import MockAsnProvider
from tests.fixtures.simulated.ct_provider import MockCertificateTransparencyProvider
from tests.fixtures.simulated.dns_provider import MockDnsProvider
from tests.fixtures.simulated.rdap_provider import MockRdapProvider
from tests.fixtures.simulated.tls_provider import MockTlsCertificateProvider
from utils.clock import FixedClock

CLOCK = FixedClock(datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC))

# Resolves to two addresses, which is what makes a *partial* ASN stage
# reachable at all — see `tests/fixtures/simulated/fixtures.py`.
TWO_ADDRESS_HOSTNAME = "github.com"


def _enrichment(**overrides: object) -> EnrichmentService:
    return EnrichmentService(
        dns_provider=overrides.get("dns") or MockDnsProvider(clock=CLOCK),  # type: ignore[arg-type]
        rdap_provider=overrides.get("rdap") or MockRdapProvider(clock=CLOCK),  # type: ignore[arg-type]
        certificate_provider=overrides.get("ct") or MockCertificateTransparencyProvider(clock=CLOCK),  # type: ignore[arg-type]
        asn_provider=overrides.get("asn") or MockAsnProvider(clock=CLOCK),  # type: ignore[arg-type]
        tls_provider=overrides.get("tls") or MockTlsCertificateProvider(clock=CLOCK),  # type: ignore[arg-type]
    )


class _PartiallyFailingAsnProvider(AsnProvider):
    """First address answered by a simulator, second one times out.

    The exact shape that made the stage rollup disagree with its own rows: a
    partial stage whose only *successful* observation was simulated.
    """

    def __init__(self) -> None:
        self._simulated = MockAsnProvider(clock=CLOCK)
        self._calls = 0

    async def lookup(self, ip_address: str) -> AsnResult:
        self._calls += 1
        if self._calls > 1:
            raise ProviderError(ProviderErrorCode.ASN_TIMEOUT, "lookup timed out")
        return await self._simulated.lookup(ip_address)


class TestAsnStageRollupProvenance:
    async def test_partial_stage_with_simulated_success_is_not_reported_as_a_real_lookup(self) -> None:
        result = await _enrichment(asn=_PartiallyFailingAsnProvider()).enrich(TWO_ADDRESS_HOSTNAME)

        rollup = next(d for d in result.diagnostics if d.provider == "asn")
        # The whole point: the stage succeeded only because a simulator
        # answered, so the rollup may not claim `ok`.
        assert rollup.status is ProviderStatus.SIMULATED
        assert rollup.status is not ProviderStatus.OK

    async def test_rollup_never_outranks_its_own_per_address_rows(self) -> None:
        """`ok` on the stage requires at least one genuinely-real success."""
        result = await _enrichment(asn=_PartiallyFailingAsnProvider()).enrich(TWO_ADDRESS_HOSTNAME)

        rollup = next(d for d in result.diagnostics if d.provider == "asn")
        observations = result.asn_coverage.observations
        assert len(observations) == 2
        succeeded = [o for o in observations if o.result is not None]
        assert succeeded, "fixture must produce at least one successful observation"
        # Every successful observation came from a simulator...
        assert all(o.result is not None and o.result.source.provider.startswith("mock_") for o in succeeded)
        # ...so the rollup says so too.
        assert rollup.status is ProviderStatus.SIMULATED

    async def test_all_simulated_stage_still_reports_simulated(self) -> None:
        """The case that already worked stays working."""
        result = await _enrichment().enrich(TWO_ADDRESS_HOSTNAME)
        rollup = next(d for d in result.diagnostics if d.provider == "asn")
        assert rollup.status is ProviderStatus.SIMULATED


class _NoDataCtProvider(CertificateTransparencyProvider):
    """Answered, and the logs genuinely hold nothing for this domain."""

    async def lookup(self, hostname: str) -> CertificateTransparencyResult:
        return CertificateTransparencyResult(
            hostname=hostname,
            certificate=None,
            status=CertificateTransparencyStatus.NO_DATA,
            source=EnrichmentSource(provider="crt_sh", retrieved_at=CLOCK.now()),
        )


class _UnreachableCtProvider(CertificateTransparencyProvider):
    """Could not be asked at all."""

    async def lookup(self, hostname: str) -> CertificateTransparencyResult:
        raise ProviderError(ProviderErrorCode.CT_UNAVAILABLE, "service unreachable")


class TestProviderOutcomesStayDistinct:
    async def test_no_data_and_unavailable_do_not_collapse(self) -> None:
        """"the logs hold nothing" and "we could not reach the logs" are different facts."""
        no_data = await _enrichment(ct=_NoDataCtProvider()).enrich(TWO_ADDRESS_HOSTNAME)
        unavailable = await _enrichment(ct=_UnreachableCtProvider()).enrich(TWO_ADDRESS_HOSTNAME)

        empty_row = next(d for d in no_data.diagnostics if d.provider == "certificate_transparency")
        failed_row = next(d for d in unavailable.diagnostics if d.provider == "certificate_transparency")

        assert empty_row.status is ProviderStatus.EMPTY
        assert empty_row.error_code is None
        assert empty_row.success is True

        assert failed_row.status is ProviderStatus.FAILED
        assert failed_row.error_code == ProviderErrorCode.CT_UNAVAILABLE
        assert failed_row.success is False

        # Neither produced a certificate — which is exactly why the statuses
        # have to carry the difference.
        assert no_data.certificate_transparency is not None
        assert no_data.certificate_transparency.certificate is None
        assert unavailable.certificate_transparency is None

    async def test_one_failing_provider_does_not_erase_the_others(self) -> None:
        result = await _enrichment(ct=_UnreachableCtProvider()).enrich(TWO_ADDRESS_HOSTNAME)

        assert result.dns is not None and result.dns.records
        assert result.rdap is not None
        assert result.live_tls is not None
        assert result.asn_coverage.successful
        assert result.certificate_transparency is None


class _NoAddressDnsProvider(DnsProvider):
    """A real answer with no A/AAAA records — a domain that only publishes
    MX/TXT records, say. DNS itself succeeded; there is simply no address
    for ASN or live TLS to work with."""

    async def lookup(self, hostname: str) -> DnsLookupResult:
        return DnsLookupResult(
            hostname=hostname,
            records=[DnsRecord(type="MX", value="mail.example.net", ttl=3600)],
            source=EnrichmentSource(provider="dns_resolver", retrieved_at=CLOCK.now()),
        )


class _RealisticTlsProvider(TlsCertificateProvider):
    """Mirrors `RealTlsCertificateProvider`'s own documented contract for an
    empty address list — see `providers/tls/live.py`, which raises exactly
    this for the same reason. The *mock* TLS provider ignores its address
    argument entirely (it is fixture-driven), so it cannot exercise this
    path; this stand-in is what makes the orchestration-level behaviour
    testable without touching the real network-facing provider."""

    async def inspect(self, hostname: str, ip_addresses: list[str]) -> TlsInspectionResult:
        if not ip_addresses:
            raise ProviderError(ProviderErrorCode.TLS_NO_ADDRESSES, f"no resolved address to inspect for '{hostname}'")
        raise AssertionError("not exercised by this test — DNS never returns an address")


class TestAsnAndLiveTlsDiagnosticsSurviveAnAddresslessDns:
    """`EnrichmentService.enrich` used to skip scheduling the ASN and live-TLS
    calls entirely whenever DNS resolved with no A/AAAA records — so their
    diagnostic rows simply never appeared, indistinguishable from a row that
    had been dropped. Both providers already had correct, documented
    behaviour for an empty address list (`AsnCoverageStatus.NO_APPLICABLE_IPS`
    and `ProviderErrorCode.TLS_NO_ADDRESSES` respectively); the bug was that
    orchestration never reached either path.
    """

    async def test_every_base_provider_still_reports_a_diagnostic_row(self) -> None:
        result = await _enrichment(dns=_NoAddressDnsProvider(), tls=_RealisticTlsProvider()).enrich(
            "no-addresses.example"
        )
        base_providers = {d.provider for d in result.diagnostics if ":" not in d.provider}
        assert base_providers == {"dns", "rdap", "certificate_transparency", "asn", "live_tls"}

    async def test_asn_reports_empty_not_silence(self) -> None:
        result = await _enrichment(dns=_NoAddressDnsProvider(), tls=_RealisticTlsProvider()).enrich(
            "no-addresses.example"
        )
        asn_row = next(d for d in result.diagnostics if d.provider == "asn")
        assert asn_row.status is ProviderStatus.EMPTY
        assert asn_row.success is True
        assert result.asn_coverage.observations == []

    async def test_live_tls_reports_the_providers_own_no_addresses_failure(self) -> None:
        result = await _enrichment(dns=_NoAddressDnsProvider(), tls=_RealisticTlsProvider()).enrich(
            "no-addresses.example"
        )
        tls_row = next(d for d in result.diagnostics if d.provider == "live_tls")
        assert tls_row.status is ProviderStatus.FAILED
        assert tls_row.error_code == ProviderErrorCode.TLS_NO_ADDRESSES
        assert result.live_tls is None


class TestSqliteStoreRejectsUnusableConfiguration:
    def test_in_memory_path_is_refused_at_construction(self) -> None:
        """Each operation opens its own connection, so ':memory:' would give
        every one of them a private, empty database — the schema created at
        construction is gone by the first write. Refuse it up front instead of
        failing every investigation with "no such table"."""
        with pytest.raises(ValueError, match="PHISHSCAN_PERSISTENCE=memory"):
            SqliteStore(":memory:")

    async def test_a_file_backed_store_still_works(self, tmp_path) -> None:  # type: ignore[no-untyped-def]
        store = SqliteStore(str(tmp_path / "phishscan.db"))
        await store.put("c", "id-1", '{"a":1}', timestamp="2026-01-01T00:00:00Z")
        assert await store.get("c", "id-1") == '{"a":1}'
