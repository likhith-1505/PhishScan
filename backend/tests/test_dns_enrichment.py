"""DNS enrichment: record handling, failure discrimination, and isolation.

The guarantee this file encodes: a DNS answer is REAL, NORMALIZED,
PROVENANCED, PRESERVED, and correctly reflected in the graph — and a *failure*
to obtain an answer is never reported as a fact about the domain.

Everything here uses an injected `resolve_fn`. Nothing touches the network.
"""

from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime

import dns.exception
import dns.resolver
import pytest

from providers.dns.resolver import RealDnsProvider, ResolvedRecordSet, normalize_record_value
from providers.errors import ProviderError, ProviderErrorCode
from services.enrichment.asn_coverage import AsnCoverage
from utils.clock import FixedClock

_NOW = datetime(2026, 6, 1, tzinfo=UTC)
_A = ResolvedRecordSet(ttl=300, values=("192.0.2.10",))
_EMPTY = ResolvedRecordSet(ttl=300, values=())


def _provider(behaviour) -> RealDnsProvider:  # noqa: ANN001
    async def resolve_fn(qname: str, rdtype: str) -> ResolvedRecordSet:
        outcome = behaviour(qname, rdtype)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    return RealDnsProvider(clock=FixedClock(_NOW), resolve_fn=resolve_fn)


def _by_type(behaviour: dict[str, object]):  # noqa: ANN202
    return lambda _q, rdtype: behaviour.get(rdtype, _EMPTY)


class TestFailureStatesAreNotCollapsed:
    """The central defect this file guards.

    `NXDOMAIN`, `NoAnswer` and `NoNameservers` were caught together and treated
    as "no records of this type". The first two are definitive statements about
    the domain; `NoNameservers` is SERVFAIL/REFUSED from every nameserver
    tried, which establishes nothing — and was being reported as a clean empty
    result indistinguishable from a domain that genuinely has no records.
    """

    async def test_nxdomain_is_a_definitive_empty_result(self) -> None:
        """The name does not exist. A real answer, and the basis of the
        insufficient-evidence path for nonexistent domains."""
        result = await _provider(lambda *_: dns.resolver.NXDOMAIN()).lookup("nope.test")
        assert result.records == []
        assert result.source is not None and result.source.provider == "dns_resolver"

    async def test_nodata_is_a_definitive_empty_result(self) -> None:
        result = await _provider(lambda *_: dns.resolver.NoAnswer()).lookup("example.test")
        assert result.records == []

    async def test_servfail_from_every_nameserver_is_a_failure_not_an_empty_result(self) -> None:
        with pytest.raises(ProviderError) as exc_info:
            await _provider(lambda *_: dns.resolver.NoNameservers()).lookup("example.test")
        assert exc_info.value.code is ProviderErrorCode.DNS_RESOLUTION_FAILED

    async def test_a_total_timeout_is_reported_as_a_timeout(self) -> None:
        with pytest.raises(ProviderError) as exc_info:
            await _provider(lambda *_: dns.exception.Timeout()).lookup("example.test")
        assert exc_info.value.code is ProviderErrorCode.DNS_TIMEOUT

    async def test_a_generic_resolver_error_is_a_failure(self) -> None:
        with pytest.raises(ProviderError) as exc_info:
            await _provider(lambda *_: dns.exception.DNSException("broken")).lookup("example.test")
        assert exc_info.value.code is ProviderErrorCode.DNS_RESOLUTION_FAILED

    async def test_four_timeouts_and_one_definitive_answer_is_not_a_failure(self) -> None:
        """One record type answering definitively means the resolver did reach
        the domain, so the result stands — but see the next test for the case
        that used to slip through."""
        behaviour = _by_type({"TXT": ResolvedRecordSet(ttl=300, values=("v=spf1 -all",))})
        result = await _provider(
            lambda q, t: dns.exception.Timeout() if t != "TXT" else behaviour(q, t)
        ).lookup("example.test")
        assert [r.value for r in result.records] == ["v=spf1 -all"]

    async def test_a_mix_of_timeouts_and_servfails_is_a_failure(self) -> None:
        """Previously only an all-timeout was a failure, so four timeouts plus
        one SERVFAIL produced "0 records, success" — a resolution failure
        presented as a domain with no DNS at all."""

        def behaviour(_q: str, rdtype: str) -> Exception:
            return dns.exception.Timeout() if rdtype != "A" else dns.resolver.NoNameservers()

        with pytest.raises(ProviderError):
            await _provider(behaviour).lookup("example.test")

    async def test_a_servfail_on_one_type_does_not_erase_the_others(self) -> None:
        result = await _provider(
            lambda _q, t: dns.resolver.NoNameservers() if t == "A" else (_A if t == "AAAA" else _EMPTY)
        ).lookup("example.test")
        assert [(r.type, r.value) for r in result.records] == [("AAAA", "192.0.2.10")]


class TestPartialFailurePreservesObservations:
    async def test_successful_types_survive_failing_ones(self) -> None:
        behaviour = _by_type(
            {
                "A": _A,
                "AAAA": dns.exception.Timeout(),
                "NS": ResolvedRecordSet(ttl=3600, values=("ns1.example.test",)),
                "MX": dns.exception.Timeout(),
                "TXT": ResolvedRecordSet(ttl=300, values=("v=spf1 -all",)),
            }
        )
        result = await _provider(lambda q, t: behaviour(q, t)).lookup("example.test")

        assert [(r.type, r.value) for r in result.records] == [
            ("A", "192.0.2.10"),
            ("NS", "ns1.example.test"),
            ("TXT", "v=spf1 -all"),
        ]


class TestRecordNormalization:
    @pytest.mark.parametrize(
        "rdtype,raw,expected",
        [
            ("NS", "NS1.EXAMPLE.COM.", "ns1.example.com"),
            ("NS", "ns1.example.com.", "ns1.example.com"),
            ("MX", "MAIL.Example.COM.", "mail.example.com"),
            ("A", "192.0.2.10", "192.0.2.10"),
            # TXT is opaque and case-sensitive — an SPF record is not a hostname.
            ("TXT", "v=SPF1 -ALL", "v=SPF1 -ALL"),
            ("NS", "   ", None),
            ("NS", "", None),
        ],
    )
    def test_values_are_canonicalised_per_record_type(
        self, rdtype: str, raw: str, expected: str | None
    ) -> None:
        assert normalize_record_value(rdtype, raw) == expected

    async def test_case_and_trailing_dot_variants_collapse_to_one_record(self) -> None:
        """The evidence list showed three nameservers where the graph — which
        canonicalizes — showed one node."""
        behaviour = _by_type(
            {"NS": ResolvedRecordSet(ttl=3600, values=("NS1.EXAMPLE.COM.", "ns1.example.com", "ns1.example.com."))}
        )
        result = await _provider(lambda q, t: behaviour(q, t)).lookup("example.com")
        assert [(r.type, r.value) for r in result.records] == [("NS", "ns1.example.com")]

    async def test_duplicate_answers_are_deduplicated(self) -> None:
        behaviour = _by_type({"A": ResolvedRecordSet(ttl=300, values=("1.2.3.4", "1.2.3.4", "1.2.3.4"))})
        result = await _provider(lambda q, t: behaviour(q, t)).lookup("example.test")
        assert len(result.records) == 1

    async def test_the_same_value_under_two_record_types_is_kept_twice(self) -> None:
        """Deduplication is per (type, value): a name appearing as both NS and
        MX is two distinct observations."""
        behaviour = _by_type(
            {
                "NS": ResolvedRecordSet(ttl=3600, values=("host.example.test",)),
                "MX": ResolvedRecordSet(ttl=3600, values=("host.example.test",)),
            }
        )
        result = await _provider(lambda q, t: behaviour(q, t)).lookup("example.test")
        assert sorted(r.type for r in result.records) == ["MX", "NS"]

    async def test_record_type_is_never_lost(self) -> None:
        behaviour = _by_type(
            {
                "A": _A,
                "AAAA": ResolvedRecordSet(ttl=300, values=("2001:db8::1",)),
                "NS": ResolvedRecordSet(ttl=3600, values=("ns1.example.test",)),
            }
        )
        result = await _provider(lambda q, t: behaviour(q, t)).lookup("example.test")
        assert {r.type for r in result.records} == {"A", "AAAA", "NS"}
        assert result.ip_addresses == ["192.0.2.10", "2001:db8::1"]
        assert result.nameservers == ["ns1.example.test"]


class TestQueryExecution:
    async def test_record_types_are_queried_concurrently(self) -> None:
        """They were awaited one after another — five round-trips of latency,
        and up to 25s at the default per-query timeout. DNS gates the ASN and
        live-TLS lookups, so the whole investigation paid for it."""

        async def slow(_q: str, rdtype: str) -> ResolvedRecordSet:
            await asyncio.sleep(0.15)
            return ResolvedRecordSet(ttl=300, values=(f"value-{rdtype}",))

        provider = RealDnsProvider(clock=FixedClock(_NOW), resolve_fn=slow)
        started = time.monotonic()
        await provider.lookup("example.test")
        elapsed = time.monotonic() - started

        assert elapsed < 0.5, f"queries took {elapsed:.2f}s — sequential, not concurrent"

    async def test_record_order_is_deterministic(self) -> None:
        async def jittery(_q: str, rdtype: str) -> ResolvedRecordSet:
            await asyncio.sleep({"A": 0.03, "AAAA": 0.01, "NS": 0.02}.get(rdtype, 0.0))
            return ResolvedRecordSet(ttl=300, values=(f"value-{rdtype}",))

        provider = RealDnsProvider(clock=FixedClock(_NOW), resolve_fn=jittery)
        orders = {tuple(r.type for r in (await provider.lookup("example.test")).records) for _ in range(5)}
        assert orders == {("A", "AAAA", "NS", "MX", "TXT")}

    async def test_every_record_type_is_queried_exactly_once(self) -> None:
        seen: list[tuple[str, str]] = []

        async def record(qname: str, rdtype: str) -> ResolvedRecordSet:
            seen.append((qname, rdtype))
            return _EMPTY

        await RealDnsProvider(clock=FixedClock(_NOW), resolve_fn=record).lookup("example.test")
        assert sorted(t for _, t in seen) == ["A", "AAAA", "MX", "NS", "TXT"]
        assert {q for q, _ in seen} == {"example.test"}

    async def test_cname_is_not_queried(self) -> None:
        """Documented rather than assumed: the product does not model CNAME.
        `DnsRecord.type` names it as a possible value, but nothing queries it
        and no graph relationship represents an alias. Asserted so the gap
        stays deliberate."""
        seen: list[str] = []

        async def record(_q: str, rdtype: str) -> ResolvedRecordSet:
            seen.append(rdtype)
            return _EMPTY

        await RealDnsProvider(clock=FixedClock(_NOW), resolve_fn=record).lookup("example.test")
        assert "CNAME" not in seen


class TestProvenanceAndTimestamps:
    async def test_the_result_names_the_resolver_that_produced_it(self) -> None:
        result = await _provider(lambda *_: _EMPTY).lookup("example.test")
        assert result.source is not None
        assert result.source.provider == "dns_resolver"

    async def test_the_timestamp_is_when_this_lookup_ran(self) -> None:
        """`retrieved_at` means "when we asked", not "when this record first
        existed". DNS answers carry no such history and none is invented."""
        result = await _provider(lambda *_: _A).lookup("example.test")
        assert result.source is not None
        assert result.source.retrieved_at == _NOW

    async def test_ttl_is_carried_through_from_the_answer(self) -> None:
        behaviour = _by_type({"A": ResolvedRecordSet(ttl=1234, values=("192.0.2.10",))})
        result = await _provider(lambda q, t: behaviour(q, t)).lookup("example.test")
        assert result.records[0].ttl == 1234


class TestNoCrossInvestigationContamination:
    @staticmethod
    def _echo_provider() -> RealDnsProvider:
        async def echo(qname: str, rdtype: str) -> ResolvedRecordSet:
            return ResolvedRecordSet(ttl=300, values=(f"addr.{qname}",) if rdtype == "A" else ())

        return RealDnsProvider(clock=FixedClock(_NOW), resolve_fn=echo)

    async def test_sequential_lookups_do_not_leak(self) -> None:
        provider = self._echo_provider()
        for hostname in ("a.test", "b.test", "a.test", "c.test"):
            result = await provider.lookup(hostname)
            assert [r.value for r in result.records] == [f"addr.{hostname}"]

    async def test_concurrent_lookups_on_one_shared_provider_do_not_leak(self) -> None:
        """The provider is an `lru_cache`d singleton shared by every
        investigation, so this is the real deployment shape."""
        provider = self._echo_provider()
        hostnames = ["x.test", "y.test", "z.test", "x.test", "y.test"]
        results = await asyncio.gather(*(provider.lookup(h) for h in hostnames))
        for hostname, result in zip(hostnames, results, strict=True):
            assert result.hostname == hostname
            assert [r.value for r in result.records] == [f"addr.{hostname}"]

    def test_the_module_holds_no_mutable_state(self) -> None:
        import providers.dns.resolver as module

        mutable = [
            name
            for name, value in vars(module).items()
            if not name.startswith("__") and isinstance(value, list | dict | set)
        ]
        assert mutable == []


class TestGraphIntegrationUsesTheDnsEvidence:
    async def test_addresses_and_nameservers_become_nodes_and_nothing_else_does(self) -> None:
        from services.enrichment.models import EnrichmentResult
        from services.graph.builder import GraphBuilder

        behaviour = _by_type(
            {
                "A": ResolvedRecordSet(ttl=300, values=("192.0.2.10", "192.0.2.11")),
                "AAAA": ResolvedRecordSet(ttl=300, values=("2001:db8::1",)),
                "NS": ResolvedRecordSet(ttl=3600, values=("NS1.Example.COM.", "ns1.example.com")),
                "MX": ResolvedRecordSet(ttl=3600, values=("mail.example.com",)),
                "TXT": ResolvedRecordSet(ttl=300, values=("v=spf1 -all",)),
            }
        )
        dns_result = await _provider(lambda q, t: behaviour(q, t)).lookup("example.com")
        graph = GraphBuilder(clock=FixedClock(_NOW)).build(
            "example.com",
            EnrichmentResult(
                hostname="example.com", dns=dns_result, rdap=None, certificate_transparency=None,
                asn_coverage=AsnCoverage(), live_tls=None,
            ),
        )

        ips = {n.label for n in graph.nodes if n.type.value == "ip"}
        nameservers = {n.label for n in graph.nodes if n.type.value == "nameserver"}
        assert ips == {"192.0.2.10", "192.0.2.11", "2001:db8::1"}
        # The NS case/dot variants collapsed in the provider, so the evidence
        # list and the graph agree on one nameserver.
        assert nameservers == {"ns1.example.com"}
        assert len([r for r in dns_result.records if r.type == "NS"]) == len(nameservers)
        # MX and TXT are collected as evidence but intentionally have no node.
        assert not any(n.label == "mail.example.com" for n in graph.nodes)

    async def test_a_malformed_address_never_becomes_a_graph_node(self) -> None:
        from services.enrichment.models import EnrichmentResult
        from services.graph.builder import GraphBuilder

        behaviour = _by_type({"A": ResolvedRecordSet(ttl=300, values=("999.999.999.999", "192.0.2.10"))})
        dns_result = await _provider(lambda q, t: behaviour(q, t)).lookup("example.com")
        graph = GraphBuilder(clock=FixedClock(_NOW)).build(
            "example.com",
            EnrichmentResult(
                hostname="example.com", dns=dns_result, rdap=None, certificate_transparency=None,
                asn_coverage=AsnCoverage(), live_tls=None,
            ),
        )
        assert {n.label for n in graph.nodes if n.type.value == "ip"} == {"192.0.2.10"}


class TestDnsAnswersCannotSteerOutboundConnections:
    """DNS resolves attacker-controlled names, so its answers are attacker
    influenced. The live-TLS provider is the only component that connects to
    one, and it filters them itself."""

    @pytest.mark.parametrize(
        "addresses",
        [
            ["127.0.0.1"],
            ["169.254.169.254"],
            ["10.0.0.1", "192.168.1.1", "172.16.0.1"],
            ["::1"],
            ["fe80::1"],
            ["::ffff:127.0.0.1"],
            ["100.64.0.1"],
        ],
    )
    async def test_a_private_only_answer_is_refused_before_any_connection(
        self, addresses: list[str]
    ) -> None:
        from providers.tls.live import RealTlsCertificateProvider

        provider = RealTlsCertificateProvider(timeout=1.0, clock=FixedClock(_NOW))
        with pytest.raises(ProviderError) as exc_info:
            await provider.inspect("attacker.test", addresses)
        assert exc_info.value.code is ProviderErrorCode.TLS_NO_PUBLIC_ADDRESS

    def test_the_address_filter_rejects_every_non_public_form(self) -> None:
        from providers.net_guard import public_addresses

        hostile = [
            "127.0.0.1", "169.254.169.254", "10.0.0.1", "192.168.1.1", "172.16.0.1",
            "::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1", "100.64.0.1", "0.0.0.0",
        ]
        assert public_addresses(hostile) == []
        assert public_addresses([*hostile, "8.8.8.8"]) == ["8.8.8.8"]
