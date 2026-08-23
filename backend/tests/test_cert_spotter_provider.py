"""SSLMate Cert Spotter provider — offline, against its real response shape.

Every fixture below mirrors an actual response observed from
`https://api.certspotter.com/v1/issuances`, not an assumed schema. The fields
are: `id`, `tbs_sha256`, `cert_sha256`, `pubkey_sha256`, `dns_names`,
`issuer` {`friendly_name`, `name`, `pubkey_sha256`}, `not_before`,
`not_after`, `revoked`.

Two absences are load-bearing and are asserted rather than assumed away: this
API reports **no serial number** and **no CT log entry timestamp**.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import httpx
import pytest

from providers.ct.cert_spotter import (
    CERT_SPOTTER_BASE_URL,
    RealCertSpotterCertificateTransparencyProvider,
)
from providers.errors import ProviderError, ProviderErrorCode
from utils.clock import FixedClock

_NOW = datetime(2026, 8, 1, tzinfo=UTC)


def _issuance(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "id": "12809115180",
        "tbs_sha256": "a7" * 32,
        "cert_sha256": "49" * 32,
        "pubkey_sha256": "54" * 32,
        "dns_names": ["example.com", "www.example.com"],
        "issuer": {
            "friendly_name": "Sectigo",
            "name": "C=GB, O=Sectigo Limited, CN=Sectigo Public Server Authentication CA OV R36",
            "pubkey_sha256": "2a" * 32,
        },
        "not_before": "2026-07-01T00:00:00Z",
        "not_after": "2026-10-01T23:59:59Z",
        "revoked": False,
    }
    base.update(overrides)
    return base


def _provider(handler, **kwargs) -> RealCertSpotterCertificateTransparencyProvider:  # noqa: ANN001
    return RealCertSpotterCertificateTransparencyProvider(
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        clock=FixedClock(_NOW),
        retry_backoff_seconds=0.0,
        **kwargs,
    )


def _json(body: object, status: int = 200, headers: dict[str, str] | None = None):  # noqa: ANN202
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status,
            content=json.dumps(body).encode(),
            headers={"content-type": "application/json", **(headers or {})},
        )

    return handler


class TestSuccessfulResponse:
    async def test_a_certificate_is_normalised_into_the_canonical_model(self) -> None:
        result = await _provider(_json([_issuance()])).lookup("example.com")

        assert result.certificate is not None
        assert result.certificate.issuer == (
            "C=GB, O=Sectigo Limited, CN=Sectigo Public Server Authentication CA OV R36"
        )
        assert result.certificate.subject == "example.com"
        assert result.certificate.valid_from == datetime(2026, 7, 1, tzinfo=UTC)
        assert result.certificate.is_self_signed is False
        assert result.source is not None and result.source.provider == "cert_spotter"
        assert result.providers == ["cert_spotter"]

    async def test_the_fingerprint_is_captured_as_the_certificates_identity(self) -> None:
        result = await _provider(_json([_issuance()])).lookup("example.com")
        assert result.fingerprint_sha256 == "49" * 32
        # No serial number exists in this API, so the fingerprint — which is
        # strictly more precise — stands in rather than a placeholder.
        assert result.certificate is not None
        assert result.certificate.serial_number == "49" * 32

    async def test_no_observation_timestamp_is_invented(self) -> None:
        """crt.sh reports `entry_timestamp`; this API reports none. Backfilling
        it with the retrieval time would claim an observation instant that was
        never reported."""
        result = await _provider(_json([_issuance()])).lookup("example.com")
        assert result.observed_at is None

    async def test_sans_are_lowercased_and_the_target_is_excluded_from_related(self) -> None:
        entry = _issuance(dns_names=["EXAMPLE.com", "www.example.com", "Other.TEST"])
        result = await _provider(_json([entry])).lookup("example.com")

        assert "example.com" in result.san_names
        assert "EXAMPLE.com" not in result.san_names
        assert result.related_domains == ["other.test"]

    async def test_wildcard_sans_are_kept_as_observations_but_not_related_domains(self) -> None:
        entry = _issuance(dns_names=["example.com", "*.example.com", "sibling.test"])
        result = await _provider(_json([entry])).lookup("example.com")

        assert "*.example.com" in result.san_names
        assert result.related_domains == ["sibling.test"]


class TestCertificateSelection:
    async def test_a_certificate_covering_the_exact_hostname_is_preferred(self) -> None:
        sibling_only = _issuance(id="1", cert_sha256="11" * 32, dns_names=["other.example.com"],
                                 issuer={"name": "CN=Sibling CA"})
        exact = _issuance(id="2", cert_sha256="22" * 32, dns_names=["example.com"],
                          issuer={"name": "CN=Exact CA"})
        result = await _provider(_json([sibling_only, exact])).lookup("example.com")

        assert result.certificate is not None
        assert result.certificate.issuer == "CN=Exact CA"

    async def test_a_currently_valid_certificate_is_preferred_over_an_expired_one(self) -> None:
        expired = _issuance(id="1", cert_sha256="11" * 32, issuer={"name": "CN=Expired CA"},
                            not_before="2024-01-01T00:00:00Z", not_after="2025-01-01T00:00:00Z")
        current = _issuance(id="2", cert_sha256="22" * 32, issuer={"name": "CN=Current CA"})
        result = await _provider(_json([expired, current])).lookup("example.com")

        assert result.certificate is not None
        assert result.certificate.issuer == "CN=Current CA"

    async def test_the_first_result_is_not_simply_taken(self) -> None:
        first = _issuance(id="1", cert_sha256="11" * 32, dns_names=["unrelated.example.com"],
                          issuer={"name": "CN=First"},
                          not_before="2024-01-01T00:00:00Z", not_after="2024-06-01T00:00:00Z")
        better = _issuance(id="2", cert_sha256="22" * 32, issuer={"name": "CN=Better"})
        result = await _provider(_json([first, better])).lookup("example.com")

        assert result.certificate is not None
        assert result.certificate.issuer == "CN=Better"

    async def test_entries_without_parseable_validity_never_become_the_certificate(self) -> None:
        result = await _provider(_json([_issuance(not_before=None, not_after=None)])).lookup("example.com")
        assert result.certificate is None


class TestDeduplication:
    async def test_one_certificate_reported_under_several_issuance_ids_collapses(self) -> None:
        same = [_issuance(id="1"), _issuance(id="2"), _issuance(id="3")]
        result = await _provider(_json(same)).lookup("example.com")

        assert result.san_names == ["example.com", "www.example.com"]
        assert result.certificate is not None


class TestEmptyAndMalformedResponses:
    async def test_an_empty_array_is_a_successful_lookup_with_no_certificate(self) -> None:
        result = await _provider(_json([])).lookup("example.com")

        assert result.certificate is None
        assert result.san_names == []
        assert result.source is not None and result.source.provider == "cert_spotter"

    async def test_malformed_json_is_a_parse_failure_not_an_empty_result(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=b"{not json", headers={"content-type": "application/json"})

        with pytest.raises(ProviderError) as exc_info:
            await _provider(handler).lookup("example.com")
        assert exc_info.value.code is ProviderErrorCode.CT_INVALID_RESPONSE

    async def test_html_where_json_is_expected_is_rejected(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=b"<html>oops</html>", headers={"content-type": "text/html"})

        with pytest.raises(ProviderError) as exc_info:
            await _provider(handler).lookup("example.com")
        assert exc_info.value.code is ProviderErrorCode.CT_INVALID_RESPONSE

    async def test_a_json_object_instead_of_an_array_is_rejected(self) -> None:
        with pytest.raises(ProviderError) as exc_info:
            await _provider(_json({"error": "nope"})).lookup("example.com")
        assert exc_info.value.code is ProviderErrorCode.CT_INVALID_RESPONSE

    async def test_malformed_records_inside_a_valid_array_are_skipped(self) -> None:
        body = ["not-a-dict", 5, None, {"id": "x"}, _issuance()]
        result = await _provider(_json(body)).lookup("example.com")
        assert result.certificate is not None


class TestHttpFailureModes:
    @pytest.mark.parametrize("status", [400, 404, 500, 502, 503])
    async def test_error_statuses_are_unavailable_not_empty(self, status: int) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(status, content=b"", headers={"content-type": "text/plain"})

        with pytest.raises(ProviderError) as exc_info:
            await _provider(handler).lookup("example.com")
        assert exc_info.value.code is ProviderErrorCode.CT_UNAVAILABLE

    async def test_a_rate_limit_is_its_own_error_code(self) -> None:
        """Distinct from unavailable so a deployment hitting the
        unauthenticated evaluation quota can tell that from an outage."""

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(429, headers={"content-type": "application/json", "retry-after": "60"})

        with pytest.raises(ProviderError) as exc_info:
            await _provider(handler).lookup("example.com")
        assert exc_info.value.code is ProviderErrorCode.CT_RATE_LIMITED
        assert "60" in exc_info.value.message

    async def test_a_timeout_is_a_timeout(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.TimeoutException("timed out")

        with pytest.raises(ProviderError) as exc_info:
            await _provider(handler).lookup("example.com")
        assert exc_info.value.code is ProviderErrorCode.CT_TIMEOUT

    async def test_a_network_failure_is_a_timeout(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("connection refused")

        with pytest.raises(ProviderError) as exc_info:
            await _provider(handler).lookup("example.com")
        assert exc_info.value.code is ProviderErrorCode.CT_TIMEOUT


class TestPagination:
    async def test_pages_are_followed_via_the_after_cursor(self) -> None:
        seen: list[str | None] = []

        def handler(request: httpx.Request) -> httpx.Response:
            after = request.url.params.get("after")
            seen.append(after)
            if after is None:
                return httpx.Response(200, json=[_issuance(id="1", cert_sha256="11" * 32)],
                                      headers={"content-type": "application/json"})
            if after == "1":
                # A real second page still covers the queried host — results
                # that do not are scoped out, so a fixture that ignores that
                # would be testing pagination against data the provider would
                # correctly discard.
                return httpx.Response(200, json=[_issuance(id="2", cert_sha256="22" * 32,
                                                           dns_names=["example.com", "page2.example.com"])],
                                      headers={"content-type": "application/json"})
            return httpx.Response(200, json=[], headers={"content-type": "application/json"})

        result = await _provider(handler).lookup("example.com")

        assert seen == [None, "1", "2"]
        assert "page2.example.com" in result.san_names

    async def test_pagination_is_bounded_by_the_page_limit(self) -> None:
        """A CT search API is not something to download in full."""
        calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(200, json=[_issuance(id=str(calls), cert_sha256=f"{calls:064x}")],
                                  headers={"content-type": "application/json"})

        await _provider(handler, max_pages=3).lookup("example.com")
        assert calls == 3

    async def test_a_repeating_cursor_terminates_rather_than_looping(self) -> None:
        """A server whose cursor stops advancing is a bug this client must not
        turn into an infinite loop."""
        calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(200, json=[_issuance(id="always-the-same")],
                                  headers={"content-type": "application/json"})

        await _provider(handler, max_pages=10).lookup("example.com")
        assert calls == 2, "the repeated cursor should stop the walk after the second page"

    async def test_an_empty_page_stops_the_walk(self) -> None:
        calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            if calls == 1:
                return httpx.Response(200, json=[_issuance()], headers={"content-type": "application/json"})
            return httpx.Response(200, json=[], headers={"content-type": "application/json"})

        await _provider(handler, max_pages=10).lookup("example.com")
        assert calls == 2


class TestQueryConstruction:
    @pytest.mark.parametrize("hostname", ["github.com", "example.com", "xn--mnchen-3ya.de"])
    async def test_the_canonical_hostname_is_queried(self, hostname: str) -> None:
        seen: list[httpx.URL] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.url)
            return httpx.Response(200, json=[], headers={"content-type": "application/json"})

        await _provider(handler).lookup(hostname)

        assert str(seen[0]).startswith(CERT_SPOTTER_BASE_URL)
        assert seen[0].params["domain"] == hostname
        # An IDN must arrive as its A-label, never percent-encoded UTF-8.
        assert "%" not in seen[0].params["domain"]

    async def test_the_query_is_not_silently_widened_to_subdomains(self) -> None:
        seen: list[httpx.URL] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.url)
            return httpx.Response(200, json=[], headers={"content-type": "application/json"})

        await _provider(handler).lookup("example.com")
        assert seen[0].params["include_subdomains"] == "false"


class TestAuthentication:
    async def test_no_authorization_header_is_sent_without_a_key(self) -> None:
        seen: list[httpx.Headers] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.headers)
            return httpx.Response(200, json=[], headers={"content-type": "application/json"})

        await _provider(handler).lookup("example.com")
        assert "authorization" not in seen[0]

    async def test_a_configured_key_is_sent_as_a_bearer_token(self) -> None:
        seen: list[httpx.Headers] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.headers)
            return httpx.Response(200, json=[], headers={"content-type": "application/json"})

        await _provider(handler, api_key="secret-key-value").lookup("example.com")
        assert seen[0]["authorization"] == "Bearer secret-key-value"

    async def test_the_api_key_never_reaches_a_log_record(self, caplog) -> None:  # noqa: ANN001
        import logging

        caplog.set_level(logging.DEBUG)
        await _provider(_json([_issuance()]), api_key="secret-key-value").lookup("example.com")

        emitted = "\n".join(
            [record.getMessage() for record in caplog.records]
            + [str(getattr(record, key, "")) for record in caplog.records for key in vars(record)]
        )
        assert "secret-key-value" not in emitted
        assert "Bearer" not in emitted
