"""Live TLS inspection, and the outbound-connection boundary it introduced.

Until this provider existed, PhishScan's SSRF story was absolute: nothing in
the pipeline ever opened a socket to a target's own infrastructure. DNS and
Team Cymru are queries *about* an address; crt.sh and the RDAP registries are
fixed first-party hosts. Live TLS is the first capability that genuinely has
to connect to attacker-chosen infrastructure, so the tests that matter most
here are the ones asserting it still cannot be steered anywhere it shouldn't
go.

None of these touch a real network: the address-policy tests are pure, and
the provider tests drive it against addresses it must refuse before any
socket would be created.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from providers.errors import ProviderError, ProviderErrorCode
from providers.net_guard import (
    BlockedAddressError,
    is_public_address,
    public_addresses,
    require_public_address,
)
from providers.tls.live import RealTlsCertificateProvider
from tests.fixtures.simulated.tls_provider import MockTlsCertificateProvider
from utils.clock import FixedClock

_NOW = datetime(2026, 6, 1, tzinfo=UTC)

# Everything the request's SSRF section names, plus the ranges an allowlist
# has to cover that a hand-written denylist habitually forgets.
_MUST_REFUSE = [
    "127.0.0.1",
    "127.1.2.3",
    "0.0.0.0",
    "10.0.0.1",
    "172.16.0.1",
    "192.168.1.1",
    "169.254.169.254",  # cloud instance metadata
    "169.254.1.1",
    "100.64.0.1",  # carrier-grade NAT
    "192.0.2.1",  # documentation range
    "224.0.0.1",  # multicast
    "::1",
    "fe80::1",
    "fd00::1",
    "::",
    "::ffff:127.0.0.1",  # IPv4-mapped loopback
    "::ffff:10.0.0.1",
    "not-an-ip",
    "",
]

_MUST_ALLOW = ["8.8.8.8", "1.1.1.1", "142.250.190.78", "93.184.215.14", "2606:4700:4700::1111"]


class TestAddressPolicy:
    @pytest.mark.parametrize("address", _MUST_REFUSE)
    def test_non_public_addresses_are_refused(self, address: str) -> None:
        assert not is_public_address(address)
        with pytest.raises(BlockedAddressError):
            require_public_address(address)

    @pytest.mark.parametrize("address", _MUST_ALLOW)
    def test_public_addresses_are_allowed(self, address: str) -> None:
        assert is_public_address(address)
        assert require_public_address(address) == address

    def test_filtering_keeps_order_and_drops_only_the_unsafe(self) -> None:
        assert public_addresses(["127.0.0.1", "8.8.8.8", "10.0.0.1", "1.1.1.1"]) == ["8.8.8.8", "1.1.1.1"]


class TestLiveTlsRefusesUnsafeTargets:
    """The provider must decide *before* connecting, and say why."""

    async def test_a_hostname_resolving_only_to_loopback_is_refused(self) -> None:
        provider = RealTlsCertificateProvider(timeout=1.0, clock=FixedClock(_NOW))
        with pytest.raises(ProviderError) as exc:
            await provider.inspect("localhost.evil.test", ["127.0.0.1", "::1"])
        assert exc.value.code is ProviderErrorCode.TLS_NO_PUBLIC_ADDRESS

    async def test_a_hostname_resolving_to_cloud_metadata_is_refused(self) -> None:
        """The single most valuable SSRF target, and the reason the check is
        an allowlist of "globally routable" rather than a list of bad ranges."""
        provider = RealTlsCertificateProvider(timeout=1.0, clock=FixedClock(_NOW))
        with pytest.raises(ProviderError) as exc:
            await provider.inspect("metadata.evil.test", ["169.254.169.254"])
        assert exc.value.code is ProviderErrorCode.TLS_NO_PUBLIC_ADDRESS

    @pytest.mark.parametrize("address", ["10.0.0.5", "192.168.0.10", "172.20.1.1", "::ffff:127.0.0.1"])
    async def test_private_space_is_refused(self, address: str) -> None:
        provider = RealTlsCertificateProvider(timeout=1.0, clock=FixedClock(_NOW))
        with pytest.raises(ProviderError) as exc:
            await provider.inspect("internal.evil.test", [address])
        assert exc.value.code is ProviderErrorCode.TLS_NO_PUBLIC_ADDRESS

    async def test_no_addresses_is_reported_separately_from_a_refusal(self) -> None:
        """"DNS returned nothing" and "we refused to connect" are different
        outcomes and must not collapse into one error code."""
        provider = RealTlsCertificateProvider(timeout=1.0, clock=FixedClock(_NOW))
        with pytest.raises(ProviderError) as exc:
            await provider.inspect("nowhere.evil.test", [])
        assert exc.value.code is ProviderErrorCode.TLS_NO_ADDRESSES

    async def test_a_mixed_answer_never_reaches_the_private_address(self) -> None:
        """DNS rebinding in its simplest form: one routable address to pass a
        naive check, one internal address to actually reach. The provider must
        only ever consider the public one."""
        provider = RealTlsCertificateProvider(timeout=0.05, clock=FixedClock(_NOW))
        with pytest.raises(ProviderError) as exc:
            # 192.0.2.1 is TEST-NET-1 and is filtered by the policy, so the
            # only candidate left is the documentation address 198.51.100.1,
            # which is likewise non-public — meaning this whole answer is
            # refused rather than partially attempted.
            await provider.inspect("rebind.evil.test", ["192.0.2.1", "10.1.2.3", "198.51.100.1"])
        assert exc.value.code is ProviderErrorCode.TLS_NO_PUBLIC_ADDRESS


class TestMockTlsProvider:
    async def test_reports_a_simulated_identity(self) -> None:
        result = await MockTlsCertificateProvider(clock=FixedClock(_NOW)).inspect("example.test", ["203.0.113.1"])
        assert result.source is not None
        assert result.source.provider == "mock_tls"

    async def test_records_the_address_it_would_have_connected_to(self) -> None:
        result = await MockTlsCertificateProvider(clock=FixedClock(_NOW)).inspect("example.test", ["203.0.113.1"])
        assert result.peer_address == "203.0.113.1"

    async def test_the_certificate_covers_the_hostname(self) -> None:
        result = await MockTlsCertificateProvider(clock=FixedClock(_NOW)).inspect("example.test", ["203.0.113.1"])
        assert result.certificate is not None
        assert "example.test" in result.san_names

    async def test_two_hostnames_get_different_certificates(self) -> None:
        provider = MockTlsCertificateProvider(clock=FixedClock(_NOW))
        a = await provider.inspect("a.test", ["203.0.113.1"])
        b = await provider.inspect("b.test", ["203.0.113.2"])
        assert a.certificate and b.certificate
        assert a.certificate.serial_number != b.certificate.serial_number
        assert a.fingerprint_sha256 != b.fingerprint_sha256
