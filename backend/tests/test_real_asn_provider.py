from __future__ import annotations

from datetime import UTC, datetime

import dns.exception
import dns.resolver
import pytest

from providers.asn.client import RealAsnProvider
from providers.errors import ProviderError, ProviderErrorCode
from utils.clock import FixedClock

_NOW = datetime(2026, 1, 1, tzinfo=UTC)

_ORIGIN_RESPONSE = ("13335 | 172.66.144.0/20 | US | arin | 2015-02-25",)
_NAME_RESPONSE = ("13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US",)


def _fake_lookup_txt(responses: dict[str, tuple[str, ...] | Exception]):
    async def lookup_txt(qname: str) -> tuple[str, ...]:
        for suffix, outcome in responses.items():
            if qname.endswith(suffix):
                if isinstance(outcome, Exception):
                    raise outcome
                return outcome
        raise dns.resolver.NXDOMAIN()

    return lookup_txt


class TestRealAsnProvider:
    async def test_ipv4_lookup_returns_asn_prefix_and_organization(self) -> None:
        provider = RealAsnProvider(
            clock=FixedClock(_NOW),
            lookup_txt=_fake_lookup_txt({"origin.asn.cymru.com": _ORIGIN_RESPONSE, "asn.cymru.com": _NAME_RESPONSE}),
        )

        result = await provider.lookup("172.66.147.243")

        assert result.asn == "AS13335"
        assert result.prefix == "172.66.144.0/20"
        assert result.country == "US"
        assert result.organization == "CLOUDFLARENET - Cloudflare, Inc., US"
        assert result.source is not None and result.source.provider == "team_cymru"

    async def test_ipv6_lookup_uses_the_origin6_zone(self) -> None:
        seen_queries: list[str] = []

        async def lookup_txt(qname: str) -> tuple[str, ...]:
            seen_queries.append(qname)
            if "origin6.asn.cymru.com" in qname:
                return ("13335 | 2606:4700::/32 | US | arin | 2015-02-25",)
            return _NAME_RESPONSE

        provider = RealAsnProvider(clock=FixedClock(_NOW), lookup_txt=lookup_txt)

        result = await provider.lookup("2606:4700:10::6814:179a")

        assert result.asn == "AS13335"
        assert any("origin6.asn.cymru.com" in q for q in seen_queries)

    async def test_invalid_ip_address_raises_asn_lookup_failed(self) -> None:
        provider = RealAsnProvider(clock=FixedClock(_NOW), lookup_txt=_fake_lookup_txt({}))

        with pytest.raises(ProviderError) as exc_info:
            await provider.lookup("not-an-ip")
        assert exc_info.value.code == ProviderErrorCode.ASN_LOOKUP_FAILED

    async def test_no_announcing_asn_raises_asn_no_data(self) -> None:
        """"The registry holds no origin for this address" is a finding about
        the address, and must not read as a lookup failure — see
        `ASN_NO_DATA` versus `ASN_LOOKUP_FAILED`."""
        provider = RealAsnProvider(clock=FixedClock(_NOW), lookup_txt=_fake_lookup_txt({}))

        with pytest.raises(ProviderError) as exc_info:
            # Has to be a globally-routable address: the documentation ranges
            # (TEST-NET-1/2/3) are not, so they take the not-applicable path
            # before any lookup happens.
            await provider.lookup("172.66.147.243")
        assert exc_info.value.code == ProviderErrorCode.ASN_NO_DATA

    async def test_timeout_raises_asn_timeout(self) -> None:
        provider = RealAsnProvider(
            clock=FixedClock(_NOW),
            lookup_txt=_fake_lookup_txt({"origin.asn.cymru.com": dns.exception.Timeout()}),
        )

        with pytest.raises(ProviderError) as exc_info:
            await provider.lookup("172.66.147.243")
        assert exc_info.value.code == ProviderErrorCode.ASN_TIMEOUT

    async def test_malformed_origin_response_raises_asn_invalid_response(self) -> None:
        """A response we could not parse is neither a failure to reach the
        provider nor a statement that the address has no origin."""
        provider = RealAsnProvider(
            clock=FixedClock(_NOW), lookup_txt=_fake_lookup_txt({"origin.asn.cymru.com": ("",)})
        )

        with pytest.raises(ProviderError) as exc_info:
            await provider.lookup("172.66.147.243")
        assert exc_info.value.code == ProviderErrorCode.ASN_INVALID_RESPONSE

    async def test_organization_name_lookup_failure_does_not_fail_the_whole_result(self) -> None:
        """We already have the ASN itself from the origin query — losing the
        friendly org name shouldn't throw away a perfectly good result."""
        provider = RealAsnProvider(
            clock=FixedClock(_NOW),
            lookup_txt=_fake_lookup_txt(
                {"origin.asn.cymru.com": _ORIGIN_RESPONSE, "asn.cymru.com": dns.exception.Timeout()}
            ),
        )

        result = await provider.lookup("172.66.147.243")

        assert result.asn == "AS13335"
        # Unavailable, and it says so. This used to report the organization as
        # the string "AS13335" — the ASN restated, indistinguishable downstream
        # from a real operator name.
        assert result.organization is None
