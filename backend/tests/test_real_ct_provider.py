from __future__ import annotations

from datetime import UTC, datetime

import httpx
import pytest

from providers.ct.crt_sh import RealCrtShCertificateTransparencyProvider
from providers.errors import ProviderError, ProviderErrorCode
from utils.clock import FixedClock

_NOW = datetime(2026, 1, 1, tzinfo=UTC)


def _make_client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _json_response(body: object, status: int = 200) -> httpx.Response:
    return httpx.Response(status, json=body)


class TestRealCrtShCertificateTransparencyProvider:
    async def test_certificate_and_related_domains_are_extracted(self) -> None:
        entries = [
            {
                "id": 12345,
                "issuer_name": "C=US, O=Let's Encrypt, CN=R3",
                "common_name": "example.com",
                "name_value": "example.com\nwww.example.com\nsibling.example.net",
                "entry_timestamp": "2025-06-01T00:00:00",
                "not_before": "2025-06-01T00:00:00",
                "not_after": "2026-09-01T00:00:00",
                "serial_number": "AABBCC",
            }
        ]
        client = _make_client(lambda request: _json_response(entries))
        provider = RealCrtShCertificateTransparencyProvider(http_client=client, clock=FixedClock(_NOW))

        result = await provider.lookup("example.com")

        assert result.certificate is not None
        assert result.certificate.issuer == "C=US, O=Let's Encrypt, CN=R3"
        assert result.certificate.subject == "example.com"
        assert result.certificate.is_self_signed is False
        assert result.certificate.serial_number == "AABBCC"
        assert result.certificate_id == "12345"
        assert set(result.san_names) == {"example.com", "www.example.com", "sibling.example.net"}
        # www.example.com is treated as "the same domain", sibling.example.net is not.
        assert result.related_domains == ["sibling.example.net"]

        await client.aclose()

    async def test_duplicate_sans_across_multiple_certificates_are_deduplicated(self) -> None:
        entries = [
            {
                "id": 1,
                "issuer_name": "CA One",
                "common_name": "example.com",
                "name_value": "example.com\nshared.example.com",
                "entry_timestamp": "2025-01-01T00:00:00",
                "not_before": "2025-01-01T00:00:00",
                "not_after": "2026-01-01T00:00:00",
            },
            {
                "id": 2,
                "issuer_name": "CA Two",
                "common_name": "example.com",
                "name_value": "example.com\nshared.example.com\nanother.example.com",
                "entry_timestamp": "2025-06-01T00:00:00",
                "not_before": "2025-06-01T00:00:00",
                "not_after": "2026-06-01T00:00:00",
            },
        ]
        client = _make_client(lambda request: _json_response(entries))
        provider = RealCrtShCertificateTransparencyProvider(http_client=client, clock=FixedClock(_NOW))

        result = await provider.lookup("example.com")

        assert result.san_names.count("shared.example.com") == 1
        assert set(result.related_domains) == {"shared.example.com", "another.example.com"}

        await client.aclose()

    async def test_duplicate_certificate_entries_do_not_duplicate_the_chosen_certificate(self) -> None:
        entry = {
            "id": 7,
            "issuer_name": "CA",
            "common_name": "example.com",
            "name_value": "example.com",
            "entry_timestamp": "2025-06-01T00:00:00",
            "not_before": "2025-06-01T00:00:00",
            "not_after": "2026-06-01T00:00:00",
        }
        client = _make_client(lambda request: _json_response([entry, entry, dict(entry, id=8)]))
        provider = RealCrtShCertificateTransparencyProvider(http_client=client, clock=FixedClock(_NOW))

        result = await provider.lookup("example.com")

        assert result.certificate is not None
        assert result.san_names == ["example.com"]

        await client.aclose()

    async def test_malformed_entries_are_skipped_not_fatal(self) -> None:
        entries: list[object] = [
            "not-a-dict",
            {"id": 1},  # missing every field this provider reads
            {
                "id": 2,
                "issuer_name": "CA",
                "common_name": "example.com",
                "name_value": "example.com",
                "entry_timestamp": "2025-06-01T00:00:00",
                "not_before": "2025-06-01T00:00:00",
                "not_after": "2026-06-01T00:00:00",
            },
        ]
        client = _make_client(lambda request: _json_response(entries))
        provider = RealCrtShCertificateTransparencyProvider(http_client=client, clock=FixedClock(_NOW))

        result = await provider.lookup("example.com")

        assert result.certificate is not None
        assert result.certificate_id == "2"

        await client.aclose()

    async def test_all_entries_missing_dates_yields_no_certificate_but_no_crash(self) -> None:
        entries = [{"id": 1, "name_value": "example.com"}]
        client = _make_client(lambda request: _json_response(entries))
        provider = RealCrtShCertificateTransparencyProvider(http_client=client, clock=FixedClock(_NOW))

        result = await provider.lookup("example.com")

        assert result.certificate is None
        assert result.san_names == ["example.com"]

        await client.aclose()

    async def test_empty_result_list_means_no_certificate_found(self) -> None:
        client = _make_client(lambda request: _json_response([]))
        provider = RealCrtShCertificateTransparencyProvider(http_client=client, clock=FixedClock(_NOW))

        result = await provider.lookup("example.com")

        assert result.certificate is None
        assert result.related_domains == []
        assert result.san_names == []

        await client.aclose()

    async def test_timeout_raises_ct_timeout(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.TimeoutException("timed out")

        client = _make_client(handler)
        provider = RealCrtShCertificateTransparencyProvider(
            http_client=client, clock=FixedClock(_NOW), retry_backoff_seconds=0.0
        )

        with pytest.raises(ProviderError) as exc_info:
            await provider.lookup("example.com")
        assert exc_info.value.code == ProviderErrorCode.CT_TIMEOUT

        await client.aclose()

    async def test_service_unavailable_raises_ct_unavailable(self) -> None:
        client = _make_client(lambda request: httpx.Response(502, text="Bad Gateway"))
        provider = RealCrtShCertificateTransparencyProvider(
            http_client=client, clock=FixedClock(_NOW), retry_backoff_seconds=0.0
        )

        with pytest.raises(ProviderError) as exc_info:
            await provider.lookup("example.com")
        assert exc_info.value.code == ProviderErrorCode.CT_UNAVAILABLE

        await client.aclose()

    async def test_a_404_carrying_an_empty_json_array_is_a_real_no_results_answer(self) -> None:
        """crt.sh answers some query shapes with 404 and a JSON body meaning
        "nothing logged". That is a successful lookup with a negative result,
        and must stay distinguishable from an outage."""
        client = _make_client(
            lambda request: httpx.Response(404, json=[], headers={"content-type": "application/json"})
        )
        provider = RealCrtShCertificateTransparencyProvider(http_client=client, clock=FixedClock(_NOW))

        result = await provider.lookup("example.com")

        assert result.certificate is None
        assert result.san_names == []
        assert result.source is not None and result.source.provider == "crt_sh"

        await client.aclose()

    async def test_a_404_carrying_an_html_error_page_is_a_failure(self) -> None:
        """The case actually observed against the live service: the fronting
        web server's own Apache 404, which says nothing whatsoever about the
        domain's certificates. Accepting it as "no certificates found" reported
        an unreachable provider as a negative finding."""
        client = _make_client(
            lambda request: httpx.Response(
                404,
                content=b"<!DOCTYPE HTML><html><head><title>404 Not Found</title></head></html>",
                headers={"content-type": "text/html; charset=iso-8859-1"},
            )
        )
        provider = RealCrtShCertificateTransparencyProvider(http_client=client, clock=FixedClock(_NOW))

        with pytest.raises(ProviderError) as exc_info:
            await provider.lookup("example.com")
        assert exc_info.value.code == ProviderErrorCode.CT_UNAVAILABLE

        await client.aclose()

    async def test_a_bodyless_404_is_a_failure(self) -> None:
        """No body means no evidence either way, so it cannot be reported as a
        negative finding about the domain."""
        client = _make_client(lambda request: httpx.Response(404))
        provider = RealCrtShCertificateTransparencyProvider(http_client=client, clock=FixedClock(_NOW))

        with pytest.raises(ProviderError) as exc_info:
            await provider.lookup("example.com")
        assert exc_info.value.code == ProviderErrorCode.CT_UNAVAILABLE

        await client.aclose()

    async def test_a_200_carrying_an_html_error_page_is_a_failure(self) -> None:
        """Load balancers in front of crt.sh have been seen returning an error
        page under a 200. Status alone is not evidence the body is usable."""
        client = _make_client(
            lambda request: httpx.Response(
                200,
                content=b"<html><body>502 Bad Gateway</body></html>",
                headers={"content-type": "text/html"},
            )
        )
        provider = RealCrtShCertificateTransparencyProvider(http_client=client, clock=FixedClock(_NOW))

        with pytest.raises(ProviderError) as exc_info:
            await provider.lookup("example.com")
        assert exc_info.value.code == ProviderErrorCode.CT_INVALID_RESPONSE

        await client.aclose()

    async def test_invalid_json_response_raises_invalid_response(self) -> None:
        client = _make_client(lambda request: httpx.Response(200, content=b"<html>not json</html>"))
        provider = RealCrtShCertificateTransparencyProvider(http_client=client, clock=FixedClock(_NOW))

        with pytest.raises(ProviderError) as exc_info:
            await provider.lookup("example.com")
        assert exc_info.value.code == ProviderErrorCode.CT_INVALID_RESPONSE

        await client.aclose()

    async def test_non_array_json_response_raises_invalid_response(self) -> None:
        client = _make_client(lambda request: _json_response({"unexpected": "shape"}))
        provider = RealCrtShCertificateTransparencyProvider(http_client=client, clock=FixedClock(_NOW))

        with pytest.raises(ProviderError) as exc_info:
            await provider.lookup("example.com")
        assert exc_info.value.code == ProviderErrorCode.CT_INVALID_RESPONSE

        await client.aclose()

    async def test_expired_certificates_still_reported_when_no_valid_ones_exist(self) -> None:
        entries = [
            {
                "id": 1,
                "issuer_name": "CA",
                "common_name": "example.com",
                "name_value": "example.com",
                "entry_timestamp": "2020-01-01T00:00:00",
                "not_before": "2020-01-01T00:00:00",
                "not_after": "2020-04-01T00:00:00",  # expired long before FixedClock's "now"
            }
        ]
        client = _make_client(lambda request: _json_response(entries))
        provider = RealCrtShCertificateTransparencyProvider(http_client=client, clock=FixedClock(_NOW))

        result = await provider.lookup("example.com")

        assert result.certificate is not None
        assert result.certificate.days_until_expiry < 0

        await client.aclose()
