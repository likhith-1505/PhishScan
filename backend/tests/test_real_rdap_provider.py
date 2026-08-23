from __future__ import annotations

import json
from datetime import UTC, datetime

import httpx
import pytest

from providers.errors import ProviderError, ProviderErrorCode
from providers.rdap.client import RealRdapProvider
from providers.rdap.interface import RdapRegistrationStatus
from utils.clock import FixedClock

_NOW = datetime(2026, 1, 1, tzinfo=UTC)

_BOOTSTRAP_BODY = {
    "services": [
        [["com", "net"], ["https://rdap.example-registry.test/"]],
        [["xyz"], ["https://rdap.xyz-registry.test/"]],
    ]
}

_VALID_RDAP_RESPONSE = {
    "objectClassName": "domain",
    "ldhName": "EXAMPLE.COM",
    "status": ["client transfer prohibited", "client update prohibited"],
    "entities": [
        {
            "objectClassName": "entity",
            "roles": ["registrar"],
            "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrar, LLC"]]],
        }
    ],
    "events": [
        {"eventAction": "registration", "eventDate": "2010-01-01T00:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"},
        {"eventAction": "last changed", "eventDate": "2025-06-01T00:00:00Z"},
    ],
    "nameservers": [{"ldhName": "NS1.EXAMPLE.COM."}, {"ldhName": "NS2.EXAMPLE.COM."}],
}


def _make_client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _bootstrap_and(*, domain_response: httpx.Response | None = None, domain_status: int = 200):
    """A handler that serves the bootstrap registry, then a canned response for the domain query."""

    def handler(request: httpx.Request) -> httpx.Response:
        if "dns.json" in str(request.url):
            return httpx.Response(200, json=_BOOTSTRAP_BODY)
        if domain_response is not None:
            return domain_response
        return httpx.Response(domain_status, json=_VALID_RDAP_RESPONSE)

    return handler


class TestRealRdapProvider:
    async def test_valid_response_is_normalized(self) -> None:
        client = _make_client(_bootstrap_and())
        provider = RealRdapProvider(http_client=client, bootstrap_url="https://dns.json", clock=FixedClock(_NOW))

        result = await provider.lookup("example.com")

        assert result.registrar == "Example Registrar, LLC"
        assert result.registered_on == datetime(2010, 1, 1, tzinfo=UTC)
        assert result.expires_on == datetime(2030, 1, 1, tzinfo=UTC)
        assert result.domain_age_days == (datetime(2026, 1, 1, tzinfo=UTC) - datetime(2010, 1, 1, tzinfo=UTC)).days
        assert result.nameservers == ["ns1.example.com", "ns2.example.com"]
        assert "client transfer prohibited" in result.status
        assert result.source is not None and result.source.provider == "rdap"

        await client.aclose()

    async def test_missing_fields_degrade_to_none_rather_than_crashing(self) -> None:
        sparse_response = httpx.Response(200, json={"objectClassName": "domain"})
        client = _make_client(_bootstrap_and(domain_response=sparse_response))
        provider = RealRdapProvider(http_client=client, bootstrap_url="https://dns.json", clock=FixedClock(_NOW))

        result = await provider.lookup("example.com")

        assert result.registrar is None
        assert result.registered_on is None
        assert result.domain_age_days is None
        assert result.nameservers == []
        assert result.status == []

        await client.aclose()

    async def test_a_404_is_a_definitive_not_registered_answer_not_a_failure(self) -> None:
        """The registry was reached and authoritatively said no such domain.
        That is an observation about the domain — an unregistered name is a
        real finding — and it used to raise, so "not registered" and "registry
        is down" both surfaced as "RDAP failed"."""
        client = _make_client(_bootstrap_and(domain_response=httpx.Response(404)))
        provider = RealRdapProvider(http_client=client, bootstrap_url="https://dns.json", clock=FixedClock(_NOW))

        result = await provider.lookup("example.com")

        assert result.registration_status is RdapRegistrationStatus.NOT_REGISTERED
        assert result.registrar is None
        assert result.registered_on is None
        assert result.source is not None and result.source.provider == "rdap"

        await client.aclose()

    async def test_a_tld_with_no_rdap_service_is_distinguishable_from_an_outage(self) -> None:
        """Roughly a third of TLDs — `.de` and `.io` among them — publish no
        RDAP service in IANA's registry at all. That is permanent, and calling
        it "unavailable" implied an outage a retry might clear."""
        client = _make_client(_bootstrap_and())
        provider = RealRdapProvider(http_client=client, bootstrap_url="https://dns.json", clock=FixedClock(_NOW))

        with pytest.raises(ProviderError) as exc_info:
            await provider.lookup("example.doesnotexisttld")
        assert exc_info.value.code == ProviderErrorCode.RDAP_TLD_NOT_SUPPORTED

        await client.aclose()

    async def test_timeout_raises_rdap_timeout(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if "dns.json" in str(request.url):
                return httpx.Response(200, json=_BOOTSTRAP_BODY)
            raise httpx.TimeoutException("timed out")

        client = _make_client(handler)
        provider = RealRdapProvider(
            http_client=client, bootstrap_url="https://dns.json", clock=FixedClock(_NOW), retry_backoff_seconds=0.0
        )

        with pytest.raises(ProviderError) as exc_info:
            await provider.lookup("example.com")
        assert exc_info.value.code == ProviderErrorCode.RDAP_TIMEOUT

        await client.aclose()

    async def test_malformed_json_response_raises_invalid_response(self) -> None:
        malformed = httpx.Response(200, content=b"not json {{{")
        client = _make_client(_bootstrap_and(domain_response=malformed))
        provider = RealRdapProvider(http_client=client, bootstrap_url="https://dns.json", clock=FixedClock(_NOW))

        with pytest.raises(ProviderError) as exc_info:
            await provider.lookup("example.com")
        assert exc_info.value.code == ProviderErrorCode.RDAP_INVALID_RESPONSE

        await client.aclose()

    async def test_rate_limiting_response_raises_rdap_unavailable(self) -> None:
        rate_limited = httpx.Response(429, text="slow down")
        client = _make_client(_bootstrap_and(domain_response=rate_limited))
        provider = RealRdapProvider(
            http_client=client, bootstrap_url="https://dns.json", clock=FixedClock(_NOW), retry_backoff_seconds=0.0
        )

        with pytest.raises(ProviderError) as exc_info:
            await provider.lookup("example.com")
        assert exc_info.value.code == ProviderErrorCode.RDAP_UNAVAILABLE

        await client.aclose()

    async def test_bootstrap_registry_is_cached_across_lookups(self) -> None:
        calls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(str(request.url))
            if "dns.json" in str(request.url):
                return httpx.Response(200, json=_BOOTSTRAP_BODY)
            return httpx.Response(200, json=_VALID_RDAP_RESPONSE)

        client = _make_client(handler)
        provider = RealRdapProvider(http_client=client, bootstrap_url="https://dns.json", clock=FixedClock(_NOW))

        await provider.lookup("example.com")
        await provider.lookup("another-example.com")

        bootstrap_calls = [c for c in calls if "dns.json" in c]
        assert len(bootstrap_calls) == 1

        await client.aclose()

    async def test_unknown_response_shape_does_not_crash(self) -> None:
        """A 200 response whose body is valid JSON but not an object (e.g. a bare list)."""
        weird = httpx.Response(200, content=json.dumps([1, 2, 3]).encode())
        client = _make_client(_bootstrap_and(domain_response=weird))
        provider = RealRdapProvider(http_client=client, bootstrap_url="https://dns.json", clock=FixedClock(_NOW))

        with pytest.raises(ProviderError) as exc_info:
            await provider.lookup("example.com")
        assert exc_info.value.code == ProviderErrorCode.RDAP_INVALID_RESPONSE

        await client.aclose()
