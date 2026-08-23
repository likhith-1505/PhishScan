"""Adversarial audit of the certificate-transparency subsystem.

Every test here corresponds to a defect that was **reproduced against the
shipped code before being fixed**, or to a property that audit confirmed
already held and that nothing was locking in. The whole 1325-test suite passed
against the broken behavior in all seven cases, which is the reason this file
exists at the granularity it does.

Nothing here touches the network: HTTP-level cases use `httpx.MockTransport`,
and the latency cases use a real loopback socket server (`_HostileServer`)
because `MockTransport` does not run httpx's timeout machinery at all — a
`MockTransport` handler that sleeps past the read timeout simply returns late,
so measuring a timeout through it proves nothing. Budgets are scaled down so
the suite stays fast; the multiplication being tested is a ratio, not an
absolute.
"""

from __future__ import annotations

import asyncio
import json
import time
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest

from domain.infrastructure.canonicalize import is_plausible_hostname, related_domains_from_sans
from domain.infrastructure.models import DnsRecord
from providers.ct.cert_spotter import RealCertSpotterCertificateTransparencyProvider
from providers.ct.crt_sh import RealCrtShCertificateTransparencyProvider
from providers.ct.failover import FailoverCertificateTransparencyProvider
from providers.ct.interface import (
    CertificateTransparencyProvider,
    CertificateTransparencyResult,
    CertificateTransparencyStatus,
)
from providers.dns.interface import DnsLookupResult, DnsProvider
from providers.errors import ProviderError, ProviderErrorCode
from providers.source import EnrichmentSource
from services.enrichment.asn_coverage import AsnCoverage
from services.enrichment.models import EnrichmentResult
from services.enrichment.service import EnrichmentService
from services.graph.builder import GraphBuilder
from utils.clock import FixedClock

_NOW = datetime(2026, 6, 1, tzinfo=UTC)


# --------------------------------------------------------------------------
# fixtures shaped like each provider's real wire format
# --------------------------------------------------------------------------


def _sh(entry_id: int, names: list[str], not_before: str, not_after: str, ts: str | None = None) -> dict[str, Any]:
    """One crt.sh JSON row."""
    return {
        "id": entry_id,
        "name_value": "\n".join(names),
        "common_name": names[0],
        "issuer_name": "C=US, O=Test CA",
        "serial_number": f"{entry_id:02x}",
        "not_before": not_before,
        "not_after": not_after,
        "entry_timestamp": ts or not_before,
    }


def _cs(entry_id: int, names: list[str], not_before: str, not_after: str, digest: str | None = None) -> dict[str, Any]:
    """One Cert Spotter issuance."""
    return {
        "id": str(entry_id),
        "cert_sha256": digest or f"{entry_id:064x}",
        "dns_names": names,
        "issuer": {"name": "C=US, O=Test CA"},
        "not_before": f"{not_before}Z",
        "not_after": f"{not_after}Z",
    }


def _client(status: int, body: bytes, content_type: str = "application/json") -> httpx.AsyncClient:
    async def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(status, content=body, headers={"content-type": content_type})

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _json_client(status: int, payload: object) -> httpx.AsyncClient:
    return _client(status, json.dumps(payload).encode())


def _crt_sh(client: httpx.AsyncClient, **kw: Any) -> RealCrtShCertificateTransparencyProvider:
    return RealCrtShCertificateTransparencyProvider(
        http_client=client, clock=FixedClock(_NOW), retry_backoff_seconds=0.0, **kw
    )


def _cert_spotter(client: httpx.AsyncClient, **kw: Any) -> RealCertSpotterCertificateTransparencyProvider:
    kw.setdefault("max_pages", 1)
    return RealCertSpotterCertificateTransparencyProvider(
        http_client=client, clock=FixedClock(_NOW), retry_backoff_seconds=0.0, **kw
    )


async def _outcome(provider: CertificateTransparencyProvider) -> str:
    """`"ok:<found>"` or the provider error code — a comparable summary of what
    a provider decided, for the cross-provider consistency tables."""
    try:
        result = await provider.lookup("example.com")
    except ProviderError as exc:
        return exc.code
    return f"ok:{result.certificate is not None}"


# ==========================================================================
# §2 / §7 — an unsuccessful HTTP status is never evidence about the domain
# ==========================================================================


class TestErrorStatusIsNeverEmptyEvidence:
    """crt.sh reported HTTP 408/429/500/503/504 as "searched, found nothing".

    The 404-means-no-results exemption was written as "any non-200 whose body
    parses as a JSON array", which silently covered every other status too. A
    finding about *us* (we were rate limited, the service is overloaded) was
    published as a finding about the *domain* (it has no logged certificate).
    """

    @pytest.mark.parametrize("status", [408, 429, 500, 502, 503, 504, 400, 403, 418])
    @pytest.mark.asyncio
    async def test_crt_sh_never_reports_an_error_status_as_a_result(self, status: int) -> None:
        with pytest.raises(ProviderError) as excinfo:
            await _crt_sh(_json_client(status, [])).lookup("example.com")
        assert excinfo.value.code in {
            ProviderErrorCode.CT_UNAVAILABLE,
            ProviderErrorCode.CT_RATE_LIMITED,
            ProviderErrorCode.CT_TIMEOUT,
        }

    @pytest.mark.parametrize("status", [408, 429, 500, 502, 503, 504])
    @pytest.mark.asyncio
    async def test_both_providers_classify_the_same_status_the_same_way(self, status: int) -> None:
        assert await _outcome(_crt_sh(_json_client(status, []))) == await _outcome(
            _cert_spotter(_json_client(status, []))
        )

    @pytest.mark.asyncio
    async def test_rate_limiting_is_distinguishable_from_an_outage(self) -> None:
        # A deployment hitting the unauthenticated evaluation limit must be
        # able to tell that from the service being down; the remedy differs.
        for provider in (_crt_sh(_json_client(429, [])), _cert_spotter(_json_client(429, []))):
            with pytest.raises(ProviderError) as excinfo:
                await provider.lookup("example.com")
            assert excinfo.value.code == ProviderErrorCode.CT_RATE_LIMITED

    @pytest.mark.asyncio
    async def test_a_genuine_200_empty_array_is_still_a_result(self) -> None:
        # The honest empty case must survive the fix — "the logs hold nothing
        # for this domain" is a real finding and must not become an error.
        result = await _crt_sh(_json_client(200, [])).lookup("example.com")
        assert result.certificate is None

    @pytest.mark.asyncio
    async def test_crt_sh_still_honours_404_as_its_no_results_convention(self) -> None:
        # Deliberately preserved, and deliberately *not* mirrored in Cert
        # Spotter: crt.sh answers some query shapes with a 404 carrying an
        # empty JSON array, and Cert Spotter's API does not use 404 that way.
        # This is the one place the two legitimately differ.
        result = await _crt_sh(_json_client(404, [])).lookup("example.com")
        assert result.certificate is None
        assert await _outcome(_cert_spotter(_json_client(404, []))) == ProviderErrorCode.CT_UNAVAILABLE

    @pytest.mark.asyncio
    async def test_an_html_error_page_is_a_failure_under_any_status(self) -> None:
        for status in (200, 404, 502):
            with pytest.raises(ProviderError):
                await _crt_sh(_client(status, b"<html>Apache</html>", "text/html")).lookup("example.com")


class TestTotalOutageIsNotNoData:
    """`unavailable` and `no_data` must never collapse — `interface.py` says so
    explicitly, and before this fix a total CT outage reported `no_data`."""

    @staticmethod
    def _failover(status: int) -> FailoverCertificateTransparencyProvider:
        return FailoverCertificateTransparencyProvider(
            _crt_sh(_json_client(status, [])),
            _cert_spotter(_json_client(status, [])),
            primary_name="crt_sh",
            secondary_name="cert_spotter",
        )

    @pytest.mark.parametrize("status", [429, 500, 502, 503, 504])
    @pytest.mark.asyncio
    async def test_both_providers_failing_raises_rather_than_reporting_no_data(self, status: int) -> None:
        with pytest.raises(ProviderError) as excinfo:
            await self._failover(status).lookup("example.com")
        assert excinfo.value.code == ProviderErrorCode.CT_UNAVAILABLE

    @pytest.mark.asyncio
    async def test_both_providers_genuinely_empty_still_reports_no_data(self) -> None:
        result = await self._failover(200).lookup("example.com")
        assert result.status is CertificateTransparencyStatus.NO_DATA
        assert [a.status for a in result.attempts] == [
            CertificateTransparencyStatus.NO_DATA,
            CertificateTransparencyStatus.NO_DATA,
        ]

    @pytest.mark.asyncio
    async def test_one_provider_failing_and_one_empty_records_both_outcomes(self) -> None:
        failover = FailoverCertificateTransparencyProvider(
            _crt_sh(_json_client(503, [])),
            _cert_spotter(_json_client(200, [])),
            primary_name="crt_sh",
            secondary_name="cert_spotter",
        )
        result = await failover.lookup("example.com")
        assert result.status is CertificateTransparencyStatus.NO_DATA
        by_provider = {a.provider: a for a in result.attempts}
        assert by_provider["crt_sh"].status is CertificateTransparencyStatus.UNAVAILABLE
        assert by_provider["crt_sh"].error_code == ProviderErrorCode.CT_UNAVAILABLE
        assert by_provider["cert_spotter"].status is CertificateTransparencyStatus.NO_DATA


class TestRetryAfterIsNeverSleptOn:
    """`Retry-After` is reported and never honoured as a sleep.

    Audited rather than fixed — this already held. It is locked in because the
    failure mode is severe and silent: an upstream header would otherwise be
    able to stall an investigation for as long as it liked, and no existing
    test asserted otherwise.
    """

    @pytest.mark.parametrize(
        "retry_after",
        ["3600", "86400", "999999999", "Wed, 21 Oct 2099 07:28:00 GMT", "soon", "-5", "0", "", "NaN"],
    )
    @pytest.mark.asyncio
    async def test_no_retry_after_value_can_extend_the_lookup(self, retry_after: str) -> None:
        async def handler(_: httpx.Request) -> httpx.Response:
            return httpx.Response(
                429, content=b"[]", headers={"content-type": "application/json", "retry-after": retry_after}
            )

        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        provider = _cert_spotter(client, request_timeout=1.0, max_attempts=2)
        started = time.monotonic()
        with pytest.raises(ProviderError) as excinfo:
            await provider.lookup("example.com")
        assert excinfo.value.code == ProviderErrorCode.CT_RATE_LIMITED
        # Bounded by *our* retry policy, not by anything the server asked for.
        assert time.monotonic() - started < 1.0

    @pytest.mark.asyncio
    async def test_the_retry_after_value_is_reported_not_discarded(self) -> None:
        async def handler(_: httpx.Request) -> httpx.Response:
            return httpx.Response(
                429, content=b"[]", headers={"content-type": "application/json", "retry-after": "120"}
            )

        with pytest.raises(ProviderError) as excinfo:
            await _cert_spotter(httpx.AsyncClient(transport=httpx.MockTransport(handler))).lookup("example.com")
        assert "120" in str(excinfo.value)

    @pytest.mark.asyncio
    async def test_repeated_rate_limiting_does_not_loop(self) -> None:
        calls = {"n": 0}

        async def handler(_: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(429, content=b"[]", headers={"content-type": "application/json"})

        with pytest.raises(ProviderError):
            await _cert_spotter(
                httpx.AsyncClient(transport=httpx.MockTransport(handler)), max_attempts=2, max_pages=5
            ).lookup("example.com")
        # 2 attempts on the first page, then the failure aborts pagination —
        # never max_pages x max_attempts requests against a rate limiter.
        assert calls["n"] == 2


# ==========================================================================
# §1 — the CT stage has a bounded latency budget
# ==========================================================================


class _HostileServer:
    """A real loopback HTTP server that misbehaves the way a CT log does.

    `httpx.MockTransport` cannot be used for these: it never invokes httpx's
    timeout machinery, so a handler that sleeps past the read timeout returns
    late instead of raising, and a measurement taken through it describes the
    harness rather than the code. This was established the hard way — an
    earlier MockTransport measurement of this same defect reported 0.00s.
    """

    def __init__(self, delay: float, *, flap: bool) -> None:
        self._delay = delay
        self._flap = flap
        self.requests: list[str] = []

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            self.requests.append((await reader.readline()).decode(errors="replace").strip())
            while (await reader.readline()) not in (b"\r\n", b"", b"\n"):
                pass
            await asyncio.sleep(self._delay)
            n = len(self.requests)
            if self._flap and n % 2 == 1:
                payload, status = b"[]", 502
            else:
                payload, status = (
                    json.dumps([_cs(n, ["example.com"], "2026-05-01T00:00:00", "2026-09-01T00:00:00")]).encode(),
                    200,
                )
            writer.write(
                b"HTTP/1.1 %d X\r\ncontent-type: application/json\r\ncontent-length: %d\r\n\r\n"
                % (status, len(payload))
                + payload
            )
            await writer.drain()
        except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError, OSError):
            pass

    async def __aenter__(self) -> _HostileServer:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        self.base_url = f"http://127.0.0.1:{self.port}/v1/issuances"
        return self

    async def __aexit__(self, *_: object) -> None:
        # Never `wait_closed()`: handlers deliberately outlive the request.
        self._server.close()


class TestCertificateTransparencyIsTimeBounded:
    """A per-request timeout is not a bound on a paginating, retrying lookup.

    Cert Spotter's cost was `max_pages` x `max_attempts` x `request_timeout`
    plus backoff, with no ceiling anywhere above it — measured at ~63s at the
    shipped 5s timeout against a server answering just under the read timeout
    and 502-ing once per page, while crt.sh's identical failure mode was capped
    at 6s by `asyncio.wait_for`. Neither the failover nor `EnrichmentService`
    imposed a deadline, so one struggling free service could hold an
    investigation for a minute.
    """

    @pytest.mark.asyncio
    async def test_cert_spotter_respects_its_own_budget_while_paginating(self) -> None:
        budget = 0.6
        async with _HostileServer(0.2, flap=True) as server:
            provider = RealCertSpotterCertificateTransparencyProvider(
                base_url=server.base_url,
                clock=FixedClock(_NOW),
                request_timeout=1.0,
                max_attempts=2,
                max_pages=5,
                retry_backoff_seconds=0.05,
                time_budget=budget,
            )
            started = time.monotonic()
            with pytest.raises(ProviderError) as excinfo:
                await provider.lookup("example.com")
            elapsed = time.monotonic() - started
            await provider.aclose()

        assert excinfo.value.code == ProviderErrorCode.CT_TIMEOUT
        # Without the budget this walked all five pages, twice each.
        assert elapsed < budget + 0.4, f"took {elapsed:.2f}s against a {budget}s budget"

    @pytest.mark.asyncio
    async def test_a_fast_paginating_lookup_is_untouched_by_the_budget(self) -> None:
        # The budget must bound the bad case without truncating the good one.
        async with _HostileServer(0.0, flap=False) as server:
            provider = RealCertSpotterCertificateTransparencyProvider(
                base_url=server.base_url, clock=FixedClock(_NOW), max_pages=5, time_budget=5.0
            )
            result = await provider.lookup("example.com")
            await provider.aclose()
            assert result.certificate is not None
            assert len(server.requests) == 5

    @pytest.mark.asyncio
    async def test_the_stage_budget_covers_both_providers_not_each_one(self) -> None:
        # The failover queries the two in sequence, so per-provider budgets
        # add up. The ceiling has to belong to the stage.
        async with (
            _HostileServer(0.3, flap=False) as primary_server,
            _HostileServer(0.3, flap=False) as secondary_server,
        ):
                failover = FailoverCertificateTransparencyProvider(
                    RealCrtShCertificateTransparencyProvider(
                        base_url=f"http://127.0.0.1:{primary_server.port}/",
                        clock=FixedClock(_NOW),
                        request_timeout=1.0,
                        time_budget=5.0,
                    ),
                    RealCertSpotterCertificateTransparencyProvider(
                        base_url=secondary_server.base_url,
                        clock=FixedClock(_NOW),
                        request_timeout=1.0,
                        max_pages=5,
                        time_budget=5.0,
                    ),
                    primary_name="crt_sh",
                    secondary_name="cert_spotter",
                    stage_budget_seconds=0.8,
                )
                started = time.monotonic()
                try:
                    result = await failover.lookup("example.com")
                    attempts = {a.provider: a for a in result.attempts}
                except ProviderError:
                    attempts = {}
                elapsed = time.monotonic() - started
                await failover.aclose()

        assert elapsed < 1.4, f"stage took {elapsed:.2f}s against a 0.8s budget"
        if attempts:
            # Whatever the secondary managed, exhausting the budget must be
            # recorded as unavailable — never as "searched and found nothing".
            assert attempts["cert_spotter"].status is not CertificateTransparencyStatus.NO_DATA

    @pytest.mark.asyncio
    async def test_an_exhausted_stage_budget_raises_rather_than_reporting_no_data(self) -> None:
        """A primary that eats the whole budget leaves the secondary unasked.

        A provider that was never queried has said nothing about the domain, so
        the stage is `unavailable`. Reporting `no_data` here would be the same
        conflation as accepting an HTTP 503 as an empty result.
        """

        class Slow(CertificateTransparencyProvider):
            async def lookup(self, hostname: str) -> CertificateTransparencyResult:
                await asyncio.sleep(0.5)
                raise AssertionError("cancelled by the stage budget before returning")

        class NeverCalled(CertificateTransparencyProvider):
            called = False

            async def lookup(self, hostname: str) -> CertificateTransparencyResult:
                type(self).called = True
                raise AssertionError("must not be queried with no budget remaining")

        failover = FailoverCertificateTransparencyProvider(
            Slow(), NeverCalled(), primary_name="crt_sh", secondary_name="cert_spotter", stage_budget_seconds=0.1
        )
        started = time.monotonic()
        with pytest.raises(ProviderError) as excinfo:
            await failover.lookup("example.com")
        assert excinfo.value.code == ProviderErrorCode.CT_UNAVAILABLE
        assert NeverCalled.called is False
        assert time.monotonic() - started < 0.4

    @pytest.mark.asyncio
    async def test_a_secondary_that_runs_out_of_budget_is_unavailable_not_no_data(self) -> None:
        class EmptyButQuick(CertificateTransparencyProvider):
            async def lookup(self, hostname: str) -> CertificateTransparencyResult:
                return CertificateTransparencyResult(
                    hostname=hostname,
                    certificate=None,
                    source=EnrichmentSource(provider="crt_sh", retrieved_at=_NOW),
                )

        class TooSlow(CertificateTransparencyProvider):
            async def lookup(self, hostname: str) -> CertificateTransparencyResult:
                await asyncio.sleep(5.0)
                raise AssertionError("cancelled by the stage budget")

        failover = FailoverCertificateTransparencyProvider(
            EmptyButQuick(),
            TooSlow(),
            primary_name="crt_sh",
            secondary_name="cert_spotter",
            stage_budget_seconds=0.2,
        )
        started = time.monotonic()
        result = await failover.lookup("example.com")
        assert time.monotonic() - started < 0.6

        by_provider = {a.provider: a for a in result.attempts}
        assert by_provider["cert_spotter"].status is CertificateTransparencyStatus.UNAVAILABLE
        assert by_provider["cert_spotter"].error_code == ProviderErrorCode.CT_TIMEOUT
        # The primary genuinely searched, so the stage as a whole is no_data —
        # but the per-provider record still says the secondary never answered.
        assert result.status is CertificateTransparencyStatus.NO_DATA
        assert by_provider["crt_sh"].status is CertificateTransparencyStatus.NO_DATA


class TestSlowCtDoesNotDelayUnrelatedEnrichment:
    """Live TLS and ASN depend only on DNS and must not wait behind CT.

    `enrich()` awaited DNS, RDAP and CT together before starting the second
    stage, so the live TLS handshake — the stronger evidence, and the one CT
    can never substitute for — was delayed by the slowest of the three.
    Certificate transparency is by far the most likely to be slow: two
    third-party log-search services, queried in sequence.
    """

    @pytest.mark.asyncio
    async def test_live_tls_starts_as_soon_as_dns_answers(self) -> None:
        started_at: dict[str, float] = {}
        ct_delay = 0.4

        class SlowCt(CertificateTransparencyProvider):
            async def lookup(self, hostname: str) -> CertificateTransparencyResult:
                await asyncio.sleep(ct_delay)
                return CertificateTransparencyResult(
                    hostname=hostname,
                    certificate=None,
                    source=EnrichmentSource(provider="crt_sh", retrieved_at=_NOW),
                )

        class ImmediateDns(DnsProvider):
            async def lookup(self, hostname: str) -> DnsLookupResult:
                return DnsLookupResult(
                    hostname=hostname,
                    records=[DnsRecord(type="A", value="93.184.216.34", ttl=300)],
                    source=EnrichmentSource(provider="dnspython", retrieved_at=_NOW),
                )

        class Unavailable:
            async def lookup(self, _: str) -> object:
                raise ProviderError(ProviderErrorCode.RDAP_UNAVAILABLE, "not part of this test")

        class TimedAsn:
            async def lookup(self, _: str) -> object:
                started_at["asn"] = time.monotonic()
                raise ProviderError(ProviderErrorCode.ASN_UNAVAILABLE, "not part of this test")

        class TimedTls:
            async def inspect(self, _: str, __: list[str]) -> object:
                started_at["live_tls"] = time.monotonic()
                raise ProviderError(ProviderErrorCode.TLS_UNAVAILABLE, "not part of this test")

        service = EnrichmentService(ImmediateDns(), Unavailable(), SlowCt(), TimedAsn(), TimedTls())  # type: ignore[arg-type]
        began = time.monotonic()
        result = await service.enrich("example.com")

        assert started_at["live_tls"] - began < ct_delay / 2
        assert started_at["asn"] - began < ct_delay / 2
        # ...and the CT result is still collected, not dropped for being slow.
        assert {d.provider for d in result.diagnostics} == {
            "dns",
            "rdap",
            "certificate_transparency",
            "asn",
            "live_tls",
        }


# ==========================================================================
# §4 — the two adapters must read equivalent evidence the same way
# ==========================================================================


async def _both(sh_rows: list[dict[str, Any]], cs_rows: list[dict[str, Any]]) -> tuple[
    CertificateTransparencyResult, CertificateTransparencyResult
]:
    """The same logical evidence through each provider's own wire format."""
    return (
        await _crt_sh(_json_client(200, sh_rows)).lookup("example.com"),
        await _cert_spotter(_json_client(200, cs_rows)).lookup("example.com"),
    )


class TestProviderSelectionAgrees:
    @pytest.mark.asyncio
    async def test_a_not_yet_valid_certificate_never_outranks_the_one_in_force(self) -> None:
        """crt.sh filtered on `not_after > now` alone — "hasn't expired".

        A certificate whose `not_before` is still in the future satisfies that
        too, so a pre-issued log entry was selected over the certificate
        actually in force and reported as this domain's certificate, with a
        `days_until_expiry` counting down from a window that has not opened.
        Cert Spotter already required both bounds; the two disagreed about
        identical evidence.
        """
        in_force = ("2026-05-01T00:00:00", "2026-09-01T00:00:00")
        future = ("2027-01-01T00:00:00", "2027-12-01T00:00:00")
        crt_sh, cert_spotter = await _both(
            [_sh(1, ["example.com"], *in_force), _sh(2, ["example.com"], *future)],
            [_cs(1, ["example.com"], *in_force), _cs(2, ["example.com"], *future)],
        )
        for result in (crt_sh, cert_spotter):
            assert result.certificate is not None
            assert result.certificate.valid_from <= _NOW <= result.certificate.valid_to
            assert result.certificate.valid_from == datetime(2026, 5, 1, tzinfo=UTC)

    @pytest.mark.asyncio
    async def test_an_all_expired_history_still_reports_the_most_recent(self) -> None:
        # Falling back to the newest expired certificate is deliberate: "the
        # last certificate this domain had" is real evidence. What must not
        # happen is presenting it as currently valid.
        expired = [_sh(1, ["example.com"], "2019-01-01T00:00:00", "2020-01-01T00:00:00")]
        result = await _crt_sh(_json_client(200, expired)).lookup("example.com")
        assert result.certificate is not None
        assert result.certificate.days_until_expiry < 0

    @pytest.mark.parametrize(
        ("names", "covers"),
        [
            (["example.com"], True),
            (["*.example.com"], False),  # RFC 6125: a wildcard never matches the bare domain
            (["www.example.com"], False),
            (["other.test", "example.com"], True),  # covered by a non-first SAN
            (["other.test"], False),
            (["EXAMPLE.COM"], True),
        ],
    )
    @pytest.mark.asyncio
    async def test_hostname_coverage_is_identical_across_providers(
        self, names: list[str], covers: bool
    ) -> None:
        window = ("2026-05-01T00:00:00", "2026-09-01T00:00:00")
        crt_sh, cert_spotter = await _both([_sh(1, names, *window)], [_cs(1, names, *window)])
        assert (crt_sh.certificate is not None) is covers
        assert (cert_spotter.certificate is not None) is covers

    @pytest.mark.asyncio
    async def test_both_providers_derive_the_same_related_domains(self) -> None:
        names = ["example.com", "www.example.com", "*.cdn.example.com", "partner.test", "münchen.de"]
        window = ("2026-05-01T00:00:00", "2026-09-01T00:00:00")
        crt_sh, cert_spotter = await _both([_sh(1, names, *window)], [_cs(1, names, *window)])
        assert crt_sh.related_domains == cert_spotter.related_domains
        assert crt_sh.related_domains == ["partner.test", "xn--mnchen-3ya.de"]


class TestMalformedSanEntriesAreNotDomains:
    """A SAN list is chosen by whoever requested the certificate.

    A CT log records what was issued without validating that every entry is a
    hostname, so entries like `not a hostname!`, `-` and `a..b.com` reached the
    graph as Domain nodes — this service asserting infrastructure that cannot
    exist. The raw list is still preserved as the observation; what is declined
    is the claim that such an entry names a domain.
    """

    _SANS = ["example.com", "not a hostname!", "..", "-", "a..b.com", "1.2.3.4", "real.example.org"]

    @pytest.mark.parametrize(
        ("name", "plausible"),
        [
            ("example.com", True),
            ("xn--mnchen-3ya.de", True),
            ("_dmarc.example.com", True),
            ("a-b.example.com", True),
            ("not a hostname!", False),
            ("..", False),
            ("-", False),
            ("a..b.com", False),
            ("-lead.example.com", False),
            ("trail-.example.com", False),
            ("localhost", False),  # single label — not a domain
            ("1.2.3.4", False),  # numeric TLD — an address, not a hostname
            ("", False),
            ("x" * 64 + ".example.com", False),  # label over 63 characters
        ],
    )
    def test_hostname_plausibility(self, name: str, plausible: bool) -> None:
        assert is_plausible_hostname(name) is plausible

    @pytest.mark.asyncio
    async def test_implausible_sans_never_become_related_domains(self) -> None:
        window = ("2026-05-01T00:00:00", "2026-09-01T00:00:00")
        crt_sh, cert_spotter = await _both([_sh(1, self._SANS, *window)], [_cs(1, self._SANS, *window)])
        for result in (crt_sh, cert_spotter):
            assert result.related_domains == ["real.example.org"]
            # The observation itself is not edited — only the claim drawn from it.
            assert "not a hostname!" in result.san_names

    @pytest.mark.asyncio
    async def test_implausible_sans_never_become_graph_nodes(self) -> None:
        result = await _crt_sh(
            _json_client(200, [_sh(1, self._SANS, "2026-05-01T00:00:00", "2026-09-01T00:00:00")])
        ).lookup("example.com")
        graph = GraphBuilder().build(
            "example.com",
            EnrichmentResult(
                hostname="example.com", dns=None, rdap=None, asn_coverage=AsnCoverage(), certificate_transparency=result
            ),
        )
        domains = {n.id for n in graph.nodes if n.type.value == "domain"}
        assert domains == {"domain:example.com", "domain:real.example.org"}

    def test_the_graph_and_the_evidence_panel_count_the_same_domains(self) -> None:
        # An IDN SAN carried as both a U-label and its A-label is one domain.
        # The graph canonicalized and built one node; `related_domains` did not
        # and listed two, so the two views of one certificate disagreed.
        sans = ["example.com", "münchen.de", "xn--mnchen-3ya.de", "partner.test"]
        assert related_domains_from_sans("example.com", sans, limit=25) == [
            "xn--mnchen-3ya.de",
            "partner.test",
        ]

    def test_the_related_domain_limit_is_applied_after_filtering(self) -> None:
        # Truncating before filtering would let junk entries consume the limit
        # and push real domains out of the result.
        sans = ["junk!", "also junk!", "a.test", "b.test", "c.test"]
        assert related_domains_from_sans("example.com", sans, limit=2) == ["a.test", "b.test"]


# ==========================================================================
# §3 — what multiple CT observations collapse into, and what survives
# ==========================================================================


class TestMultipleObservations:
    """`CertificateTransparencyResult` holds exactly one `certificate`.

    This is a documented shape of the current model, not a defect found here,
    and these tests pin down precisely what is retained so the collapse stays
    visible rather than becoming folklore. Certificate *identity* (the DER
    digest, or the log record id when a provider reports no digest) is what
    deduplicates; CT *observation* identity is not modelled separately, and a
    second graph entity is deliberately not invented for it.
    """

    _WINDOW = ("2026-05-01T00:00:00", "2026-09-01T00:00:00")

    @pytest.mark.asyncio
    async def test_one_certificate_logged_twice_is_deduplicated_by_digest(self) -> None:
        shared = "d" * 64
        result = await _cert_spotter(
            _json_client(
                200,
                [
                    _cs(1, ["example.com"], *self._WINDOW, digest=shared),
                    _cs(2, ["example.com"], *self._WINDOW, digest=shared),
                ],
            )
        ).lookup("example.com")
        assert result.fingerprint_sha256 == shared
        assert result.san_names == ["example.com"]

    @pytest.mark.asyncio
    async def test_distinct_certificates_contribute_their_sans_even_though_one_is_selected(self) -> None:
        # The evidence that survives the collapse is the union of SAN coverage.
        # Only one certificate is described in detail; the others are not
        # silently discarded, they are represented by their names.
        result = await _cert_spotter(
            _json_client(
                200,
                [
                    _cs(1, ["example.com", "old.example.net"], "2024-01-01T00:00:00", "2025-01-01T00:00:00"),
                    _cs(2, ["example.com", "new.example.net"], *self._WINDOW),
                ],
            )
        ).lookup("example.com")
        assert result.certificate is not None
        assert result.certificate.valid_from == datetime(2026, 5, 1, tzinfo=UTC)
        assert set(result.related_domains) == {"old.example.net", "new.example.net"}

    @pytest.mark.asyncio
    async def test_renewals_select_the_one_currently_in_force(self) -> None:
        result = await _cert_spotter(
            _json_client(
                200,
                [
                    _cs(1, ["example.com"], "2024-01-01T00:00:00", "2025-01-01T00:00:00"),
                    _cs(2, ["example.com"], "2025-01-01T00:00:00", "2026-01-01T00:00:00"),
                    _cs(3, ["example.com"], *self._WINDOW),
                ],
            )
        ).lookup("example.com")
        assert result.certificate is not None
        assert result.certificate.days_until_expiry == 92

    @pytest.mark.asyncio
    async def test_overlapping_validity_windows_select_the_most_recently_issued(self) -> None:
        result = await _cert_spotter(
            _json_client(
                200,
                [
                    _cs(1, ["example.com"], "2026-01-01T00:00:00", "2026-12-01T00:00:00"),
                    _cs(2, ["example.com"], "2026-05-01T00:00:00", "2026-07-01T00:00:00"),
                ],
            )
        ).lookup("example.com")
        assert result.certificate is not None
        assert result.certificate.valid_from == datetime(2026, 5, 1, tzinfo=UTC)

    @pytest.mark.asyncio
    async def test_a_certificate_covering_the_target_only_by_wildcard_is_still_selected(self) -> None:
        result = await _cert_spotter(
            _json_client(200, [_cs(1, ["*.example.com", "example.net"], *self._WINDOW)])
        ).lookup("www.example.com")
        assert result.certificate is not None
        assert "*.example.com" in result.san_names
        assert "*.example.com" not in result.related_domains  # a pattern, not a domain


# ==========================================================================
# §6 — a CT observation must never become a claim about what is served now
# ==========================================================================


class TestCtEvidenceIsNotLiveEvidence:
    """"Observed in a CT log" and "served by this host" are different claims.

    A CT entry proves a certificate was *issued*. It says nothing about what
    the host presents today — a domain that has rotated CAs will have a recent
    CT entry naming the old issuer.
    """

    @pytest.mark.asyncio
    async def test_ct_attaches_by_observed_in_ct_and_never_presents_cert(self) -> None:
        result = await _crt_sh(
            _json_client(200, [_sh(1, ["example.com"], "2026-05-01T00:00:00", "2026-09-01T00:00:00")])
        ).lookup("example.com")
        graph = GraphBuilder().build(
            "example.com",
            EnrichmentResult(
                hostname="example.com", dns=None, rdap=None, asn_coverage=AsnCoverage(), certificate_transparency=result
            ),
        )
        edge_types = {e.type.value for e in graph.edges}
        assert "observed_in_ct" in edge_types
        assert "presents_cert" not in edge_types

    @pytest.mark.asyncio
    async def test_the_ct_certificate_node_is_labelled_as_a_ct_record(self) -> None:
        result = await _crt_sh(
            _json_client(200, [_sh(1, ["example.com"], "2026-05-01T00:00:00", "2026-09-01T00:00:00")])
        ).lookup("example.com")
        graph = GraphBuilder().build(
            "example.com",
            EnrichmentResult(
                hostname="example.com", dns=None, rdap=None, asn_coverage=AsnCoverage(), certificate_transparency=result
            ),
        )
        cert_nodes = [n for n in graph.nodes if n.type.value == "tls_certificate"]
        assert len(cert_nodes) == 1
        assert cert_nodes[0].metadata["description"] == "Certificate transparency record"
        assert cert_nodes[0].provenance.source.value == "certificate_transparency"

    @pytest.mark.asyncio
    async def test_an_expired_ct_certificate_is_not_presented_as_current(self) -> None:
        result = await _crt_sh(
            _json_client(200, [_sh(1, ["example.com"], "2019-01-01T00:00:00", "2020-01-01T00:00:00")])
        ).lookup("example.com")
        assert result.certificate is not None
        assert result.certificate.days_until_expiry < 0
        assert result.certificate.valid_to < _NOW

    @pytest.mark.asyncio
    async def test_a_ct_lookup_never_populates_the_live_tls_field(self) -> None:
        result = await _crt_sh(
            _json_client(200, [_sh(1, ["example.com"], "2026-05-01T00:00:00", "2026-09-01T00:00:00")])
        ).lookup("example.com")
        enrichment = EnrichmentResult(
            hostname="example.com", dns=None, rdap=None, asn_coverage=AsnCoverage(), certificate_transparency=result
        )
        assert enrichment.live_tls is None
        assert enrichment.certificate_transparency is not None


class TestOneCertificateSeenBothWaysIsOneNode:
    """The graph contract the certificate inspector now depends on.

    A certificate observed both in a live handshake and in a CT log is *one*
    certificate. Because certificate nodes are identified by their SHA-256 DER
    digest, that is one node carrying both a `presents_cert` and an
    `observed_in_ct` edge — which is how the frontend decides whether CT
    recorded something different from what is being served.

    The frontend used to decide that by comparing `serialNumber` fields
    instead. Cert Spotter reports no serial and substitutes the fingerprint, so
    that comparison pitted an X.509 serial against a SHA-256 digest, was
    unconditionally unequal, and presented one certificate as two. Confirmed on
    wikipedia.org, whose live and logged certificates are byte-identical.
    """

    _WINDOW = (datetime(2026, 5, 1, tzinfo=UTC), datetime(2026, 9, 1, tzinfo=UTC))

    @staticmethod
    def _graph(live_digest: str, ct_digest: str) -> Any:
        from domain.infrastructure.models import CertificateInfo
        from providers.tls.interface import TlsInspectionResult

        valid_from, valid_to = TestOneCertificateSeenBothWaysIsOneNode._WINDOW
        certificate = CertificateInfo(
            issuer="C=US, O=Let's Encrypt, CN=YE2",
            subject="example.com",
            valid_from=valid_from,
            valid_to=valid_to,
            serial_number="62387C4D2B6E686767EFF54CE0B7E26BDDF",
            is_self_signed=False,
            days_until_expiry=92,
        )
        source = EnrichmentSource(provider="live_tls", retrieved_at=_NOW)
        return GraphBuilder().build(
            "example.com",
            EnrichmentResult(
                hostname="example.com",
                dns=None,
                rdap=None,
                asn_coverage=AsnCoverage(),
                live_tls=TlsInspectionResult(
                    hostname="example.com",
                    certificate=certificate,
                    fingerprint_sha256=live_digest,
                    san_names=["example.com"],
                    source=source,
                ),
                certificate_transparency=CertificateTransparencyResult(
                    hostname="example.com",
                    certificate=certificate.model_copy(update={"serial_number": ct_digest}),
                    fingerprint_sha256=ct_digest,
                    san_names=["example.com"],
                    providers=["cert_spotter"],
                    source=EnrichmentSource(provider="cert_spotter", retrieved_at=_NOW),
                ),
            ),
        )

    def test_the_same_certificate_produces_one_node_with_both_edges(self) -> None:
        digest = "08e0b65df41fb075ec91c1dcd2cacc4e8c7dda53b754806525117b32f7b73253"
        graph = self._graph(digest, digest)
        cert_nodes = [n for n in graph.nodes if n.type.value == "tls_certificate"]
        assert len(cert_nodes) == 1
        relations = {e.type.value: e.target for e in graph.edges if e.target == cert_nodes[0].id}
        assert relations.keys() == {"presents_cert", "observed_in_ct"}

    def test_genuinely_different_certificates_stay_two_nodes(self) -> None:
        graph = self._graph("17f8fd2e" + "0" * 56, "5fc67129" + "0" * 56)
        cert_nodes = [n for n in graph.nodes if n.type.value == "tls_certificate"]
        assert len(cert_nodes) == 2
        targets = {e.type.value: e.target for e in graph.edges if e.type.value in {"presents_cert", "observed_in_ct"}}
        assert targets["presents_cert"] != targets["observed_in_ct"]
