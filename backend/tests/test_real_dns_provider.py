from __future__ import annotations

from collections.abc import Mapping

import dns.exception
import dns.resolver
import pytest

from providers.dns.resolver import RealDnsProvider, ResolvedRecordSet, _extract_value
from providers.errors import ProviderError, ProviderErrorCode

_ALL_TYPES = ("A", "AAAA", "NS", "MX", "TXT")


def _fake_resolve_fn(responses: Mapping[str, ResolvedRecordSet | Exception]):
    """A `resolve_fn` double: `responses` maps record type -> a canned
    `ResolvedRecordSet`, an exception instance to raise, or is simply absent
    (treated as `NoAnswer`, the normal "no records of this type" case)."""

    async def resolve(qname: str, rdtype: str) -> ResolvedRecordSet:
        outcome = responses.get(rdtype)
        if isinstance(outcome, Exception):
            raise outcome
        if outcome is None:
            raise dns.resolver.NoAnswer()
        return outcome

    return resolve


class TestExtractValue:
    """Unit tests for the raw-rdata -> string parsing dnspython's real
    resolver feeds through — exercised directly since `RealDnsProvider`'s
    injected `resolve_fn` boundary already returns pre-extracted strings."""

    def test_generic_record_strips_trailing_dot(self) -> None:
        assert _extract_value("NS", "ns1.example.com.") == "ns1.example.com"

    def test_a_record_passes_through(self) -> None:
        assert _extract_value("A", "93.184.216.34") == "93.184.216.34"

    def test_mx_returns_bare_exchange_hostname(self) -> None:
        class FakeMx:
            exchange = "aspmx.l.google.com."

        assert _extract_value("MX", FakeMx()) == "aspmx.l.google.com"

    def test_null_mx_exchange_is_skipped(self) -> None:
        """A lone "." exchange is RFC 7505's explicit "no mail accepted"."""

        class FakeMx:
            exchange = "."

        assert _extract_value("MX", FakeMx()) is None

    def test_txt_joins_and_decodes_chunked_strings(self) -> None:
        class FakeTxt:
            strings = [b"v=spf1 ", b"-all"]

        assert _extract_value("TXT", FakeTxt()) == "v=spf1 -all"

    def test_txt_with_no_strings_falls_back_to_str_representation(self) -> None:
        class FakeTxt:
            strings: list[bytes] = []

            def __str__(self) -> str:
                return "unparsed-txt-rdata"

        assert _extract_value("TXT", FakeTxt()) == "unparsed-txt-rdata"


class TestRealDnsProvider:
    async def test_a_and_aaaa_populate_ip_addresses(self) -> None:
        provider = RealDnsProvider(
            resolve_fn=_fake_resolve_fn(
                {
                    "A": ResolvedRecordSet(ttl=300, values=("93.184.216.34",)),
                    "AAAA": ResolvedRecordSet(ttl=300, values=("2606:2800:220:1::1",)),
                }
            )
        )
        result = await provider.lookup("example.com")

        assert set(result.ip_addresses) == {"93.184.216.34", "2606:2800:220:1::1"}
        assert result.source is not None
        assert result.source.provider == "dns_resolver"

    async def test_ns_populates_nameservers(self) -> None:
        provider = RealDnsProvider(
            resolve_fn=_fake_resolve_fn(
                {"NS": ResolvedRecordSet(ttl=3600, values=("ns1.example.com", "ns2.example.com"))}
            )
        )
        result = await provider.lookup("example.com")

        assert result.nameservers == ["ns1.example.com", "ns2.example.com"]

    async def test_ttl_is_preserved_per_record_type(self) -> None:
        provider = RealDnsProvider(
            resolve_fn=_fake_resolve_fn({"A": ResolvedRecordSet(ttl=123, values=("1.2.3.4",))})
        )
        result = await provider.lookup("example.com")

        assert result.records[0].ttl == 123

    async def test_one_record_type_timing_out_does_not_fail_the_whole_lookup(self) -> None:
        provider = RealDnsProvider(
            resolve_fn=_fake_resolve_fn(
                {
                    "A": ResolvedRecordSet(ttl=300, values=("1.2.3.4",)),
                    "AAAA": dns.exception.Timeout(),
                }
            )
        )
        result = await provider.lookup("example.com")

        assert result.ip_addresses == ["1.2.3.4"]

    async def test_every_record_type_timing_out_raises_dns_timeout(self) -> None:
        provider = RealDnsProvider(
            resolve_fn=_fake_resolve_fn({t: dns.exception.Timeout() for t in _ALL_TYPES})
        )

        with pytest.raises(ProviderError) as exc_info:
            await provider.lookup("example.com")
        assert exc_info.value.code == ProviderErrorCode.DNS_TIMEOUT

    async def test_nxdomain_on_every_type_is_a_normal_empty_result_not_an_error(self) -> None:
        """NXDOMAIN is a definitive answer ("this name doesn't exist"), not a
        provider failure — the lookup should succeed with zero records."""
        provider = RealDnsProvider(
            resolve_fn=_fake_resolve_fn({t: dns.resolver.NXDOMAIN() for t in _ALL_TYPES})
        )

        result = await provider.lookup("does-not-exist.example")

        assert result.records == []
        assert result.hostname == "does-not-exist.example"

    async def test_no_answer_for_one_type_is_silently_skipped(self) -> None:
        """Most domains simply have no AAAA/TXT records — that shouldn't log as an error."""
        provider = RealDnsProvider(
            resolve_fn=_fake_resolve_fn({"A": ResolvedRecordSet(ttl=300, values=("1.2.3.4",))})
        )

        result = await provider.lookup("example.com")

        assert [r.type for r in result.records] == ["A"]

    async def test_empty_hostname_raises_before_any_query(self) -> None:
        called: list[str] = []

        async def resolve(qname: str, rdtype: str) -> ResolvedRecordSet:
            called.append(rdtype)
            return ResolvedRecordSet(ttl=300, values=())

        provider = RealDnsProvider(resolve_fn=resolve)

        with pytest.raises(ProviderError) as exc_info:
            await provider.lookup("")
        assert exc_info.value.code == ProviderErrorCode.DNS_RESOLUTION_FAILED
        assert called == []

    async def test_malformed_dns_exception_is_treated_as_resolution_failure_and_skipped(self) -> None:
        class WeirdDnsError(dns.exception.DNSException):
            pass

        provider = RealDnsProvider(
            resolve_fn=_fake_resolve_fn(
                {
                    "A": ResolvedRecordSet(ttl=300, values=("1.2.3.4",)),
                    "NS": WeirdDnsError(),
                }
            )
        )

        result = await provider.lookup("example.com")

        assert result.ip_addresses == ["1.2.3.4"]
        assert result.nameservers == []
