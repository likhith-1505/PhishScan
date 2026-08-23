"""Adversarial audit of IP -> ASN enrichment.

Every test here corresponds to a defect reproduced against the shipped code
before being fixed, or to a property that audit confirmed already held and
that nothing was locking in.

No test needs the network: the provider takes an injectable `lookup_txt`, so
Team Cymru's wire format is exercised as fixture text.

The one structural limitation this file does *not* test away, because it is
real: `EnrichmentService` performs exactly one ASN lookup, for
`dns.ip_addresses[0]`. A domain resolving to addresses in several networks
therefore gets one ASN observation, and the remaining IP nodes carry no
`ANNOUNCED_BY` edge. That is missing evidence rather than wrong evidence — no
IP is attributed to a network it was not observed in — but it is a limitation,
and `TestOnlyObservedAddressesAreQueried` pins the current behaviour so a
change to it is deliberate.
"""

from __future__ import annotations

import asyncio
import ipaddress
from datetime import UTC, datetime

import dns.exception
import dns.name
import dns.resolver
import pytest

from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.models import DnsRecord
from providers.asn.client import RealAsnProvider, _origin_query_name
from providers.asn.interface import AsnResult
from providers.dns.interface import DnsLookupResult
from providers.errors import ProviderError, ProviderErrorCode
from providers.source import EnrichmentSource
from services.enrichment.asn_coverage import AsnCoverage
from services.enrichment.models import EnrichmentResult
from services.graph.builder import GraphBuilder
from utils.clock import FixedClock

_NOW = datetime(2026, 6, 1, tzinfo=UTC)
_ORIGIN = "13335 | 172.66.144.0/20 | US | arin | 2015-02-25"
_NAME = "13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US"
_IP = "172.66.147.243"


def _provider(*, origin: object = (_ORIGIN,), name: object = (_NAME,)) -> RealAsnProvider:
    """A provider whose two TXT lookups are fixture text (or an exception)."""

    async def lookup_txt(qname: str) -> tuple[str, ...]:
        answer = name if qname.startswith("AS") and qname.endswith(".asn.cymru.com") else origin
        if isinstance(answer, Exception):
            raise answer
        assert isinstance(answer, tuple)
        return answer

    return RealAsnProvider(clock=FixedClock(_NOW), lookup_txt=lookup_txt)


def _source(provider: str) -> EnrichmentSource:
    return EnrichmentSource(provider=provider, retrieved_at=_NOW)


# ==========================================================================
# query construction — the only place an address becomes a network request
# ==========================================================================


class TestQueryNameConstruction:
    @pytest.mark.parametrize(
        ("address", "expected"),
        [
            ("8.8.8.8", "8.8.8.8.origin.asn.cymru.com"),
            ("1.1.1.1", "1.1.1.1.origin.asn.cymru.com"),
            ("20.207.73.82", "82.73.207.20.origin.asn.cymru.com"),
        ],
    )
    def test_ipv4_reverses_the_octets(self, address: str, expected: str) -> None:
        assert _origin_query_name(ipaddress.ip_address(address)) == expected

    @pytest.mark.parametrize("address", ["2001:4860:4860::8888", "2606:4700:4700::1111"])
    def test_ipv6_uses_reversed_nibbles_under_origin6(self, address: str) -> None:
        name = _origin_query_name(ipaddress.ip_address(address))
        assert name.endswith(".origin6.asn.cymru.com")
        assert len(name.removesuffix(".origin6.asn.cymru.com").split(".")) == 32

    def test_compressed_and_expanded_ipv6_produce_one_query_name(self) -> None:
        # Otherwise one address would be two query identities, and two lookups.
        compressed = _origin_query_name(ipaddress.ip_address("2001:db8::1"))
        expanded = _origin_query_name(ipaddress.ip_address("2001:0db8:0000:0000:0000:0000:0000:0001"))
        assert compressed == expanded

    def test_an_ipv4_mapped_ipv6_address_is_queried_as_ipv4(self) -> None:
        """`::ffff:1.2.3.4` used to take the IPv6 branch, where `.exploded`
        keeps the dotted-quad tail — so stripping colons left the dots and
        reversing produced `4...3...2...1.f.f.f.f...`, a name with empty labels
        that dnspython rejects with `EmptyLabel` from inside the resolver."""
        name = _origin_query_name(ipaddress.ip_address("::ffff:1.2.3.4"))
        assert name == "4.3.2.1.origin.asn.cymru.com"
        dns.name.from_text(name)  # must not raise

    @pytest.mark.parametrize(
        "address",
        ["::ffff:1.2.3.4", "::ffff:0102:0304", "2001:db8::1", "8.8.8.8", "::1", "0.0.0.0"],
    )
    def test_every_generated_name_is_a_valid_dns_name(self, address: str) -> None:
        # The query name is derived from a parsed address object, never from
        # caller text, so no input can inject a label.
        name = _origin_query_name(ipaddress.ip_address(address))
        parsed = dns.name.from_text(name)
        assert parsed.is_absolute()
        assert str(parsed).endswith("asn.cymru.com.")


class TestInputIntegrity:
    @pytest.mark.parametrize(
        "value",
        [
            "",
            "not-an-ip",
            "999.999.999.999",
            "1.2.3",
            "1.2.3.4.5",
            "2001:zzzz::1",
            " 1.2.3.4",
            "1.2.3.4 ",
            "1.2.3.4\n",
            "1.2.3.4\r\nfoo",
            "1.2.3.4\x00",
            "example.com",
            "$(whoami)",
            "../../etc/passwd",
            "1.2.3.4;ls",
        ],
    )
    @pytest.mark.asyncio
    async def test_non_addresses_are_rejected_before_any_query(self, value: str) -> None:
        queried: list[str] = []

        async def spy(qname: str) -> tuple[str, ...]:
            queried.append(qname)
            return ()

        provider = RealAsnProvider(clock=FixedClock(_NOW), lookup_txt=spy)
        with pytest.raises(ProviderError) as excinfo:
            await provider.lookup(value)
        assert excinfo.value.code == ProviderErrorCode.ASN_LOOKUP_FAILED
        assert queried == [], f"a query was issued for {value!r}"


class TestNonRoutableAddressesAreNotQueried:
    """Nothing announces a private address, and asking anyway sent a target's
    internal addressing to a third party."""

    @pytest.mark.parametrize(
        "address",
        [
            "127.0.0.1",
            "10.0.0.5",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.169.254",  # cloud metadata endpoint
            "100.64.0.1",  # CGNAT
            "0.0.0.0",
            "224.0.0.1",  # multicast
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",  # loopback wearing an IPv6 wrapper
        ],
    )
    @pytest.mark.asyncio
    async def test_no_lookup_is_attempted(self, address: str) -> None:
        queried: list[str] = []

        async def spy(qname: str) -> tuple[str, ...]:
            queried.append(qname)
            return ()

        provider = RealAsnProvider(clock=FixedClock(_NOW), lookup_txt=spy)
        with pytest.raises(ProviderError) as excinfo:
            await provider.lookup(address)
        assert excinfo.value.code == ProviderErrorCode.ASN_NOT_APPLICABLE
        assert queried == [], f"{address} was sent to the ASN provider"


# ==========================================================================
# response handling
# ==========================================================================


class TestFailureSemanticsAreDistinct:
    """Five different situations that must never collapse into each other."""

    @pytest.mark.asyncio
    async def test_success(self) -> None:
        result = await _provider().lookup(_IP)
        assert result.asn == "AS13335"

    @pytest.mark.asyncio
    async def test_registry_holds_no_origin_is_no_data(self) -> None:
        assert (await self._code(origin=())) == ProviderErrorCode.ASN_NO_DATA

    @pytest.mark.asyncio
    async def test_nxdomain_is_no_data(self) -> None:
        assert (await self._code(origin=dns.resolver.NXDOMAIN())) == ProviderErrorCode.ASN_NO_DATA

    @pytest.mark.asyncio
    async def test_timeout_is_a_timeout_not_an_absent_asn(self) -> None:
        assert (await self._code(origin=dns.exception.Timeout())) == ProviderErrorCode.ASN_TIMEOUT

    @pytest.mark.asyncio
    async def test_servfail_from_every_nameserver_is_a_lookup_failure(self) -> None:
        # We never got an answer — not the same as the address having no origin.
        assert (
            await self._code(origin=dns.resolver.NoNameservers())
        ) == ProviderErrorCode.ASN_LOOKUP_FAILED

    @pytest.mark.asyncio
    async def test_unparseable_response_is_an_invalid_response(self) -> None:
        assert (await self._code(origin=("",))) == ProviderErrorCode.ASN_INVALID_RESPONSE

    @staticmethod
    async def _code(*, origin: object) -> str:
        with pytest.raises(ProviderError) as excinfo:
            await _provider(origin=origin).lookup(_IP)
        return excinfo.value.code


class TestProviderResponseValidation:
    """Provider text is data, not truth."""

    @pytest.mark.parametrize(
        "origin_field",
        ["garbage", "AS13335", "-1", "99999999999", "0x1", "13335abc", "", "   "],
    )
    @pytest.mark.asyncio
    async def test_a_non_numeric_as_token_never_becomes_an_asn(self, origin_field: str) -> None:
        """`"garbage | ..."` produced the ASN `ASgarbage`, a graph node
        `asn:ASgarbage`, and a follow-up query to `ASgarbage.asn.cymru.com`."""
        with pytest.raises(ProviderError) as excinfo:
            await _provider(origin=(f"{origin_field} | 172.66.144.0/20 | US | arin | 2015",)).lookup(_IP)
        assert excinfo.value.code == ProviderErrorCode.ASN_INVALID_RESPONSE

    @pytest.mark.asyncio
    async def test_a_valid_asn_survives_alongside_junk_tokens(self) -> None:
        result = await _provider(origin=("junk 13335 more | 172.66.144.0/20 | US | a | 2015",)).lookup(_IP)
        assert result.asn == "AS13335"
        assert result.origin_asns == ("AS13335",)


class TestPrefixValidation:
    """A prefix is only a fact about this address if it actually contains it."""

    @pytest.mark.asyncio
    async def test_a_valid_prefix_is_kept_and_normalized(self) -> None:
        result = await _provider(origin=("13335 | 172.66.144.0/20 | US | a | 2015",)).lookup(_IP)
        assert result.prefix == "172.66.144.0/20"

    @pytest.mark.parametrize(
        "prefix",
        [
            "10.0.0.0/8",  # does not contain the queried address
            "2001:db8::/32",  # wrong address family
            "not-a-prefix",
            "172.66.144.0/99",
            "172.66.144.0",  # a bare address, no prefix length
        ],
    )
    @pytest.mark.asyncio
    async def test_an_impossible_prefix_is_dropped_not_passed_through(self, prefix: str) -> None:
        result = await _provider(origin=(f"13335 | {prefix} | US | a | 2015",)).lookup(_IP)
        assert result.prefix is None
        # ...and dropping it does not throw away the ASN, which is still real.
        assert result.asn == "AS13335"

    @pytest.mark.asyncio
    async def test_a_prefix_is_never_inferred_when_the_provider_reports_none(self) -> None:
        result = await _provider(origin=("13335 |  | US | a | 2015",)).lookup(_IP)
        assert result.prefix is None


class TestOrganizationIsNeverFabricated:
    """`organization` used to fall back to `f"AS{asn}"` — the ASN restated,
    indistinguishable downstream from a real operator name. It reached the
    graph node's `organization` metadata, the API's `asnOrganization`, the UI's
    hosting-provider field and a "Hosting network (…)" evidence sentence."""

    @pytest.mark.asyncio
    async def test_a_reported_name_is_kept_verbatim(self) -> None:
        result = await _provider().lookup(_IP)
        assert result.organization == "CLOUDFLARENET - Cloudflare, Inc., US"

    @pytest.mark.parametrize(
        "name_answer",
        [
            (),
            ("13335 | US | arin | 2010-07-14",),  # no AS Name field
            ("13335 | US | arin | 2010 | ",),  # empty AS Name field
            dns.exception.Timeout(),
            dns.resolver.NXDOMAIN(),
        ],
    )
    @pytest.mark.asyncio
    async def test_an_unavailable_name_reads_as_unavailable(self, name_answer: object) -> None:
        result = await _provider(name=name_answer).lookup(_IP)
        assert result.organization is None
        assert result.asn == "AS13335"  # losing the name never loses the ASN

    @pytest.mark.parametrize(
        "as_name",
        [
            "GOOGLE - Google LLC, US",
            "a" * 300,
            "Ünïcödé Netz GmbH, DE",
            "NET | WITH | PIPES",  # split on "|" stops at field 4, so this truncates
        ],
    )
    @pytest.mark.asyncio
    async def test_unusual_names_are_carried_rather_than_rejected(self, as_name: str) -> None:
        result = await _provider(name=(f"13335 | US | arin | 2010 | {as_name}",)).lookup(_IP)
        assert result.organization is not None
        assert as_name.startswith(result.organization)


class TestMultiOriginPrefixes:
    """A prefix genuinely can be announced by more than one AS.

    Team Cymru reports that as several space-separated ASNs in one field, or as
    several TXT answers. Reading `answers[0].split()[0]` discarded the extras
    *and* made the selection depend on DNS answer order, which is not stable —
    so two lookups of one address could name different networks.
    """

    @pytest.mark.asyncio
    async def test_several_asns_in_one_field_are_all_preserved(self) -> None:
        result = await _provider(origin=("13335 4134 | 172.66.144.0/20 | US | a | 2015",)).lookup(_IP)
        assert result.origin_asns == ("AS4134", "AS13335")
        assert result.origin_selection == "lowest_asn"

    @pytest.mark.asyncio
    async def test_several_answers_are_all_preserved(self) -> None:
        result = await _provider(
            origin=(
                "13335 | 172.66.144.0/20 | US | a | 2015",
                "4134 | 172.66.144.0/20 | CN | a | 2015",
            )
        ).lookup(_IP)
        assert result.origin_asns == ("AS4134", "AS13335")

    @pytest.mark.asyncio
    async def test_selection_does_not_depend_on_answer_order(self) -> None:
        forward = await _provider(
            origin=("13335 | 172.66.144.0/20 | US | a | 2015", "4134 | 172.66.144.0/20 | CN | a | 2015")
        ).lookup(_IP)
        reverse = await _provider(
            origin=("4134 | 172.66.144.0/20 | CN | a | 2015", "13335 | 172.66.144.0/20 | US | a | 2015")
        ).lookup(_IP)
        assert forward.asn == reverse.asn
        assert forward.origin_asns == reverse.origin_asns

    @pytest.mark.asyncio
    async def test_a_single_origin_says_so(self) -> None:
        result = await _provider().lookup(_IP)
        assert result.origin_selection == "single"
        assert result.origin_asns == ("AS13335",)

    @pytest.mark.asyncio
    async def test_duplicate_origins_collapse(self) -> None:
        result = await _provider(origin=("13335 13335 | 172.66.144.0/20 | US | a | 2015",)).lookup(_IP)
        assert result.origin_asns == ("AS13335",)
        assert result.origin_selection == "single"


class TestCanonicalIdentity:
    @pytest.mark.parametrize(
        ("given", "canonical"),
        [
            ("2001:4860:4860:0000:0000:0000:0000:8888", "2001:4860:4860::8888"),
            ("2001:4860:4860::8888", "2001:4860:4860::8888"),
            ("2001:4860:4860::8888".upper(), "2001:4860:4860::8888"),
            ("8.8.8.8", "8.8.8.8"),
        ],
    )
    @pytest.mark.asyncio
    async def test_the_result_names_the_address_canonically(self, given: str, canonical: str) -> None:
        result = await _provider(origin=("15169 | 2001:4860::/32 | US | a | 2015",)).lookup(given)
        assert result.ip_address == canonical


# ==========================================================================
# graph integration
# ==========================================================================


def _graph(dns_addresses: list[str], *asns: AsnResult) -> object:
    dns_result = (
        DnsLookupResult(
            hostname="example.com",
            records=[DnsRecord(type="A" if ":" not in a else "AAAA", value=a, ttl=300) for a in dns_addresses],
            source=_source("dnspython"),
        )
        if dns_addresses
        else None
    )
    return GraphBuilder().build(
        "example.com",
        EnrichmentResult(
            hostname="example.com",
            dns=dns_result,
            rdap=None,
            asn_coverage=AsnCoverage.of(*asns),
            certificate_transparency=None,
        ),
    )


def _asn(ip: str, number: str = "AS13335", organization: str | None = "CLOUDFLARENET") -> AsnResult:
    return AsnResult(
        ip_address=ip,
        asn=number,
        origin_asns=(number,),
        organization=organization,
        prefix=None,
        source=_source("team_cymru"),
    )


class TestGraphIntegration:
    def test_an_observed_address_gets_an_announced_by_edge(self) -> None:
        graph = _graph(["1.1.1.1"], _asn("1.1.1.1"))
        edges = [(e.source, e.target) for e in graph.edges if e.type is EdgeType.ANNOUNCED_BY]  # type: ignore[attr-defined]
        assert edges == [("ip:1.1.1.1", "asn:AS13335")]

    def test_no_orphan_asn_node_for_an_unobserved_address(self) -> None:
        graph = _graph(["9.9.9.9"], _asn("1.1.1.1"))
        assert not any(n.type is NodeType.ASN for n in graph.nodes)  # type: ignore[attr-defined]
        assert not any(e.type is EdgeType.ANNOUNCED_BY for e in graph.edges)  # type: ignore[attr-defined]
        assert any(n.type is NodeType.IP for n in graph.nodes)  # type: ignore[attr-defined]

    def test_a_failed_asn_lookup_leaves_the_ip_node_intact(self) -> None:
        graph = _graph(["1.1.1.1"])
        assert any(n.id == "ip:1.1.1.1" for n in graph.nodes)  # type: ignore[attr-defined]
        assert not any(n.type is NodeType.ASN for n in graph.nodes)  # type: ignore[attr-defined]

    def test_duplicate_dns_addresses_produce_one_ip_node_and_one_edge(self) -> None:
        graph = _graph(["1.1.1.1", "1.1.1.1", "1.1.1.1"], _asn("1.1.1.1"))
        assert len([n for n in graph.nodes if n.type is NodeType.IP]) == 1  # type: ignore[attr-defined]
        assert len([e for e in graph.edges if e.type is EdgeType.ANNOUNCED_BY]) == 1  # type: ignore[attr-defined]

    def test_an_expanded_ipv6_asn_result_matches_its_compressed_ip_node(self) -> None:
        graph = _graph(["2001:4860:4860::8888"], _asn("2001:4860:4860::8888"))
        edges = [(e.source, e.target) for e in graph.edges if e.type is EdgeType.ANNOUNCED_BY]  # type: ignore[attr-defined]
        assert edges == [("ip:2001:4860:4860::8888", "asn:AS13335")]

    def test_an_absent_organization_is_not_recorded_as_one(self) -> None:
        graph = _graph(["1.1.1.1"], _asn("1.1.1.1", organization=None))
        node = next(n for n in graph.nodes if n.type is NodeType.ASN)  # type: ignore[attr-defined]
        assert "organization" not in node.metadata
        assert node.metadata["description"] == "Announcing network"

    def test_multiple_origins_are_recorded_on_the_node(self) -> None:
        asn = AsnResult(
            ip_address="1.1.1.1",
            asn="AS4134",
            origin_asns=("AS4134", "AS13335"),
            origin_selection="lowest_asn",
            organization=None,
            source=_source("team_cymru"),
        )
        node = next(n for n in _graph(["1.1.1.1"], asn).nodes if n.type is NodeType.ASN)  # type: ignore[attr-defined]
        assert node.metadata["origin_asns"] == ["AS4134", "AS13335"]
        assert node.metadata["origin_selection"] == "lowest_asn"

    def test_every_announced_by_edge_carries_asn_provenance(self) -> None:
        graph = _graph(["1.1.1.1"], _asn("1.1.1.1"))
        edge = next(e for e in graph.edges if e.type is EdgeType.ANNOUNCED_BY)  # type: ignore[attr-defined]
        assert edge.provenance.source.value == "asn"
        # The ASN observation instant, not DNS's — the two are separate lookups.
        assert edge.provenance.observed_at == _NOW


class TestOnlyObservedAddressesAreQueried:
    """`EnrichmentService` derives the ASN target from DNS and nothing else."""

    @pytest.mark.asyncio
    async def test_no_dns_addresses_means_no_asn_query(self) -> None:
        from services.enrichment.service import EnrichmentService

        queried: list[str] = []

        class Dns:
            async def lookup(self, hostname: str) -> DnsLookupResult:
                return DnsLookupResult(hostname=hostname, records=[], source=_source("dnspython"))

        class Asn:
            async def lookup(self, ip: str) -> AsnResult:
                queried.append(ip)
                raise AssertionError("no ASN lookup should happen without an address")

        class Absent:
            async def lookup(self, _: str) -> object:
                raise ProviderError(ProviderErrorCode.RDAP_UNAVAILABLE, "not part of this test")

            async def inspect(self, _: str, __: list[str]) -> object:
                raise ProviderError(ProviderErrorCode.TLS_UNAVAILABLE, "not part of this test")

        service = EnrichmentService(Dns(), Absent(), Absent(), Asn(), Absent())  # type: ignore[arg-type]
        result = await service.enrich("example.com")
        assert queried == []
        assert result.asn is None

    @pytest.mark.asyncio
    async def test_the_queried_address_is_one_dns_returned(self) -> None:
        from services.enrichment.service import EnrichmentService

        queried: list[str] = []
        addresses = ["1.1.1.1", "9.9.9.9"]

        class Dns:
            async def lookup(self, hostname: str) -> DnsLookupResult:
                return DnsLookupResult(
                    hostname=hostname,
                    records=[DnsRecord(type="A", value=a, ttl=300) for a in addresses],
                    source=_source("dnspython"),
                )

        class Asn:
            async def lookup(self, ip: str) -> AsnResult:
                queried.append(ip)
                return _asn(ip)

        class Absent:
            async def lookup(self, _: str) -> object:
                raise ProviderError(ProviderErrorCode.RDAP_UNAVAILABLE, "not part of this test")

            async def inspect(self, _: str, __: list[str]) -> object:
                raise ProviderError(ProviderErrorCode.TLS_UNAVAILABLE, "not part of this test")

        service = EnrichmentService(Dns(), Absent(), Absent(), Asn(), Absent())  # type: ignore[arg-type]
        result = await service.enrich("example.com")

        # One lookup per resolved address, and only for addresses DNS returned.
        # This previously asserted exactly one lookup, pinning the
        # single-address limitation; closing that gap is what this change is.
        assert sorted(queried) == sorted(addresses)
        assert [o.ip_address for o in result.asn_coverage.observations] == addresses


class TestConcurrencyAndIsolation:
    """One provider instance is shared process-wide (`dependencies.py` caches
    it), so it must hold no per-lookup state."""

    @pytest.mark.asyncio
    async def test_concurrent_lookups_do_not_cross_contaminate(self) -> None:
        table = {
            "1.1.1.1": ("13335", "1.1.1.0/24", "CLOUDFLARENET"),
            "8.8.8.8": ("15169", "8.8.8.0/24", "GOOGLE"),
            "9.9.9.9": ("19281", "9.9.9.0/24", "QUAD9"),
        }
        by_asn = {v[0]: v[2] for v in table.values()}

        async def lookup_txt(qname: str) -> tuple[str, ...]:
            await asyncio.sleep(0.01)  # force interleaving
            if qname.startswith("AS"):
                number = qname.split(".")[0].removeprefix("AS")
                return (f"{number} | US | arin | 2010 | {by_asn[number]}",)
            address = ".".join(reversed(qname.split(".origin")[0].split(".")))
            number, prefix, _ = table[address]
            return (f"{number} | {prefix} | US | arin | 2015",)

        provider = RealAsnProvider(clock=FixedClock(_NOW), lookup_txt=lookup_txt)
        results = await asyncio.gather(*[provider.lookup(ip) for ip in list(table) * 4])

        for result in results:
            expected_asn, expected_prefix, expected_org = table[result.ip_address]
            assert result.asn == f"AS{expected_asn}"
            assert result.prefix == expected_prefix
            assert result.organization == expected_org

    @pytest.mark.asyncio
    async def test_a_repeated_address_is_not_served_stale_data_from_another(self) -> None:
        provider = _provider()
        first = await provider.lookup(_IP)
        await _provider(origin=("15169 | 8.8.8.0/24 | US | a | 2015",), name=()).lookup("8.8.8.8")
        again = await provider.lookup(_IP)
        assert (again.asn, again.organization) == (first.asn, first.organization)

    @pytest.mark.asyncio
    async def test_cancellation_propagates(self) -> None:
        async def slow(_: str) -> tuple[str, ...]:
            await asyncio.sleep(10)
            return ()

        provider = RealAsnProvider(clock=FixedClock(_NOW), lookup_txt=slow)
        task = asyncio.create_task(provider.lookup(_IP))
        await asyncio.sleep(0.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task


class TestTimestampSemantics:
    """ASN enrichment observes *current* routing, and says so.

    `retrieved_at` is when this lookup ran. It is never a claim that the
    IP-to-ASN relationship held at any earlier time, and there is no historical
    routing archive behind it — see `services/graph/live_graph_provider.py` for
    the same limitation stated for the whole enrichment path.
    """

    @pytest.mark.asyncio
    async def test_the_asn_observation_carries_its_own_retrieval_time(self) -> None:
        result = await _provider().lookup(_IP)
        assert result.source is not None
        assert result.source.provider == "team_cymru"
        assert result.source.retrieved_at == _NOW

    def test_the_asn_node_does_not_borrow_the_dns_observation_time(self) -> None:
        dns_at = datetime(2026, 5, 1, tzinfo=UTC)
        asn_at = datetime(2026, 6, 1, tzinfo=UTC)
        graph = GraphBuilder().build(
            "example.com",
            EnrichmentResult(
                hostname="example.com",
                dns=DnsLookupResult(
                    hostname="example.com",
                    records=[DnsRecord(type="A", value="1.1.1.1", ttl=300)],
                    source=EnrichmentSource(provider="dnspython", retrieved_at=dns_at),
                ),
                rdap=None,
                certificate_transparency=None,
                asn_coverage=AsnCoverage.of(AsnResult(
                    ip_address="1.1.1.1",
                    asn="AS13335",
                    origin_asns=("AS13335",),
                    organization="CLOUDFLARENET",
                    source=EnrichmentSource(provider="team_cymru", retrieved_at=asn_at),
                )),
            ),
        )
        ip_node = next(n for n in graph.nodes if n.type is NodeType.IP)
        asn_node = next(n for n in graph.nodes if n.type is NodeType.ASN)
        assert ip_node.first_seen == dns_at
        assert asn_node.first_seen == asn_at

    def test_no_asn_node_claims_a_last_seen_it_never_observed(self) -> None:
        graph = _graph(["1.1.1.1"], _asn("1.1.1.1"))
        asn_node = next(n for n in graph.nodes if n.type is NodeType.ASN)  # type: ignore[attr-defined]
        # A single lookup establishes one instant, not a range.
        assert asn_node.last_seen is None
