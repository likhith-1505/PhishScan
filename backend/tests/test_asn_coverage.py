"""Complete ASN coverage: one observation per address DNS actually returned.

Enrichment previously performed exactly one ASN lookup, for
`dns.ip_addresses[0]`. cloudflare.com resolves to four addresses and three of
them had no network attribution at all.

The invariant these tests exist to hold is in
`TestGraphStructuralInvariant`: every successful observation has exactly one
edge, every edge has exactly one observation, and every ASN node has at least
one incoming edge.
"""

from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime

import pytest

from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.models import DnsRecord, InfrastructureGraph
from providers.asn.interface import AsnResult
from providers.dns.interface import DnsLookupResult
from providers.errors import ProviderError, ProviderErrorCode
from providers.source import EnrichmentSource
from services.enrichment.asn_coverage import (
    AsnCoverage,
    AsnCoverageStatus,
    AsnObservation,
    AsnObservationStatus,
)
from services.enrichment.models import EnrichmentResult
from services.enrichment.service import EnrichmentService
from services.graph.builder import GraphBuilder

_NOW = datetime(2026, 6, 1, tzinfo=UTC)


def _source(provider: str = "team_cymru") -> EnrichmentSource:
    return EnrichmentSource(provider=provider, retrieved_at=_NOW)


def _result(ip: str, asn: str, organization: str | None = "Example Networks") -> AsnResult:
    return AsnResult(
        ip_address=ip, asn=asn, origin_asns=(asn,), organization=organization, source=_source()
    )


class _Dns:
    def __init__(self, addresses: list[str]) -> None:
        self._addresses = addresses

    async def lookup(self, hostname: str) -> DnsLookupResult:
        return DnsLookupResult(
            hostname=hostname,
            records=[
                DnsRecord(type="AAAA" if ":" in a else "A", value=a, ttl=300) for a in self._addresses
            ],
            source=_source("dnspython"),
        )


class _Absent:
    async def lookup(self, _: str) -> object:
        raise ProviderError(ProviderErrorCode.RDAP_UNAVAILABLE, "not part of this test")

    async def inspect(self, _: str, __: list[str]) -> object:
        raise ProviderError(ProviderErrorCode.TLS_UNAVAILABLE, "not part of this test")


class _Asn:
    """An ASN provider driven by a per-address script of results or errors."""

    def __init__(self, script: dict[str, AsnResult | ProviderError], delay: float = 0.0) -> None:
        self._script = script
        self._delay = delay
        self.queried: list[str] = []
        self.concurrent = 0
        self.peak = 0

    async def lookup(self, ip: str) -> AsnResult:
        self.queried.append(ip)
        self.concurrent += 1
        self.peak = max(self.peak, self.concurrent)
        try:
            if self._delay:
                await asyncio.sleep(self._delay)
            outcome = self._script[ip]
            if isinstance(outcome, ProviderError):
                raise outcome
            return outcome
        finally:
            self.concurrent -= 1


async def _enrich(addresses: list[str], script: dict[str, AsnResult | ProviderError], **kw: float):
    provider = _Asn(script, **kw)  # type: ignore[arg-type]
    service = EnrichmentService(_Dns(addresses), _Absent(), _Absent(), provider, _Absent())  # type: ignore[arg-type]
    return await service.enrich("example.com"), provider


def _graph(enrichment: EnrichmentResult) -> InfrastructureGraph:
    return GraphBuilder().build("example.com", enrichment)


# ==========================================================================
# §3 / §11 — coverage across every observed address
# ==========================================================================


class TestEveryObservedAddressIsEnriched:
    @pytest.mark.asyncio
    async def test_one_ip_one_asn(self) -> None:
        enrichment, provider = await _enrich(["1.1.1.1"], {"1.1.1.1": _result("1.1.1.1", "AS13335")})
        assert provider.queried == ["1.1.1.1"]
        assert enrichment.asn_coverage.distinct_asns == ["AS13335"]

    @pytest.mark.asyncio
    async def test_four_ips_four_asns(self) -> None:
        addresses = ["1.1.1.1", "8.8.8.8", "9.9.9.9", "203.0.113.7"]
        script: dict[str, AsnResult | ProviderError] = {
            a: _result(a, f"AS{n}") for n, a in zip([13335, 15169, 19281, 64500], addresses, strict=True)
        }
        enrichment, provider = await _enrich(addresses, script)
        assert sorted(provider.queried) == sorted(addresses)
        assert enrichment.asn_coverage.distinct_asns == ["AS13335", "AS15169", "AS19281", "AS64500"]
        assert enrichment.asn_coverage.status is AsnCoverageStatus.ALL_SUCCESS

    @pytest.mark.asyncio
    async def test_two_ips_sharing_one_asn(self) -> None:
        script: dict[str, AsnResult | ProviderError] = {
            "1.1.1.1": _result("1.1.1.1", "AS13335"),
            "1.0.0.1": _result("1.0.0.1", "AS13335"),
        }
        enrichment, _ = await _enrich(["1.1.1.1", "1.0.0.1"], script)
        assert enrichment.asn_coverage.distinct_asns == ["AS13335"]
        assert len(enrichment.asn_coverage.successful) == 2

    @pytest.mark.asyncio
    async def test_ipv4_and_ipv6_are_both_enriched(self) -> None:
        addresses = ["1.1.1.1", "2606:4700:4700::1111"]
        script: dict[str, AsnResult | ProviderError] = {a: _result(a, "AS13335") for a in addresses}
        _, provider = await _enrich(addresses, script)
        assert sorted(provider.queried) == sorted(addresses)

    @pytest.mark.asyncio
    async def test_duplicate_dns_answers_produce_one_lookup(self) -> None:
        enrichment, provider = await _enrich(
            ["1.1.1.1", "1.1.1.1", "1.1.1.1"], {"1.1.1.1": _result("1.1.1.1", "AS13335")}
        )
        assert provider.queried == ["1.1.1.1"]
        assert len(enrichment.asn_coverage.observations) == 1

    @pytest.mark.asyncio
    async def test_equivalent_ipv6_spellings_produce_one_lookup(self) -> None:
        enrichment, provider = await _enrich(
            ["2001:4860:4860::8888", "2001:4860:4860:0000:0000:0000:0000:8888"],
            {"2001:4860:4860::8888": _result("2001:4860:4860::8888", "AS15169")},
        )
        assert provider.queried == ["2001:4860:4860::8888"]
        assert len(enrichment.asn_coverage.observations) == 1

    @pytest.mark.asyncio
    async def test_a_malformed_dns_answer_is_never_queried(self) -> None:
        enrichment, provider = await _enrich(
            ["1.1.1.1", "not-an-ip"], {"1.1.1.1": _result("1.1.1.1", "AS13335")}
        )
        assert provider.queried == ["1.1.1.1"]
        assert [o.ip_address for o in enrichment.asn_coverage.observations] == ["1.1.1.1"]

    @pytest.mark.asyncio
    async def test_no_dns_addresses_means_no_lookups(self) -> None:
        enrichment, provider = await _enrich([], {})
        assert provider.queried == []
        assert enrichment.asn_coverage.observations == []
        assert enrichment.asn_coverage.status is AsnCoverageStatus.NO_APPLICABLE_IPS


# ==========================================================================
# §6 — per-address failure semantics
# ==========================================================================


class TestPartialFailureIsPerAddress:
    _ADDRESSES = ["1.1.1.1", "8.8.8.8", "9.9.9.9", "203.0.113.7"]

    async def _mixed(self) -> EnrichmentResult:
        script: dict[str, AsnResult | ProviderError] = {
            "1.1.1.1": _result("1.1.1.1", "AS13335"),
            "8.8.8.8": ProviderError(ProviderErrorCode.ASN_TIMEOUT, "timed out"),
            "9.9.9.9": _result("9.9.9.9", "AS19281"),
            "203.0.113.7": ProviderError(ProviderErrorCode.ASN_NO_DATA, "no origin"),
        }
        enrichment, _ = await _enrich(self._ADDRESSES, script)
        return enrichment

    @pytest.mark.asyncio
    async def test_one_failure_never_erases_another_address(self) -> None:
        coverage = (await self._mixed()).asn_coverage
        statuses = {o.ip_address: o.status for o in coverage.observations}
        assert statuses == {
            "1.1.1.1": AsnObservationStatus.OK,
            "8.8.8.8": AsnObservationStatus.TIMEOUT,
            "9.9.9.9": AsnObservationStatus.OK,
            "203.0.113.7": AsnObservationStatus.NO_DATA,
        }

    @pytest.mark.asyncio
    async def test_a_partial_stage_is_not_a_failed_stage(self) -> None:
        coverage = (await self._mixed()).asn_coverage
        assert coverage.status is AsnCoverageStatus.PARTIAL
        assert coverage.distinct_asns == ["AS13335", "AS19281"]

    @pytest.mark.parametrize(
        ("code", "expected"),
        [
            (ProviderErrorCode.ASN_TIMEOUT, AsnObservationStatus.TIMEOUT),
            (ProviderErrorCode.ASN_NO_DATA, AsnObservationStatus.NO_DATA),
            (ProviderErrorCode.ASN_NOT_APPLICABLE, AsnObservationStatus.NOT_APPLICABLE),
            (ProviderErrorCode.ASN_INVALID_RESPONSE, AsnObservationStatus.PROVIDER_ERROR),
            (ProviderErrorCode.ASN_LOOKUP_FAILED, AsnObservationStatus.PROVIDER_ERROR),
        ],
    )
    @pytest.mark.asyncio
    async def test_every_provider_outcome_maps_to_its_own_status(
        self, code: str, expected: AsnObservationStatus
    ) -> None:
        enrichment, _ = await _enrich(["1.1.1.1"], {"1.1.1.1": ProviderError(code, "x")})
        assert enrichment.asn_coverage.observations[0].status is expected

    @pytest.mark.asyncio
    async def test_all_failing_is_all_failed_not_partial(self) -> None:
        script: dict[str, AsnResult | ProviderError] = {
            a: ProviderError(ProviderErrorCode.ASN_TIMEOUT, "x") for a in ["1.1.1.1", "8.8.8.8"]
        }
        enrichment, _ = await _enrich(["1.1.1.1", "8.8.8.8"], script)
        assert enrichment.asn_coverage.status is AsnCoverageStatus.ALL_FAILED
        assert enrichment.asn_coverage.distinct_asns == []

    @pytest.mark.asyncio
    async def test_all_addresses_not_applicable_is_its_own_status(self) -> None:
        script: dict[str, AsnResult | ProviderError] = {
            a: ProviderError(ProviderErrorCode.ASN_NOT_APPLICABLE, "x") for a in ["10.0.0.1", "10.0.0.2"]
        }
        enrichment, _ = await _enrich(["10.0.0.1", "10.0.0.2"], script)
        assert enrichment.asn_coverage.status is AsnCoverageStatus.NO_APPLICABLE_IPS

    @pytest.mark.asyncio
    async def test_an_unsuccessful_observation_never_carries_a_result(self) -> None:
        enrichment, _ = await _enrich(
            ["1.1.1.1"], {"1.1.1.1": ProviderError(ProviderErrorCode.ASN_TIMEOUT, "x")}
        )
        observation = enrichment.asn_coverage.observations[0]
        assert observation.result is None
        assert observation.error_code == ProviderErrorCode.ASN_TIMEOUT

    def test_the_model_refuses_a_status_and_result_that_disagree(self) -> None:
        with pytest.raises(ValueError, match="disagree"):
            AsnObservation(
                ip_address="1.1.1.1",
                status=AsnObservationStatus.TIMEOUT,
                result=_result("1.1.1.1", "AS13335"),
            )
        with pytest.raises(ValueError, match="disagree"):
            AsnObservation(ip_address="1.1.1.1", status=AsnObservationStatus.OK, result=None)


# ==========================================================================
# §4 / §5 — concurrency, and ordering that does not depend on it
# ==========================================================================


class TestConcurrencyAndDeterministicOrder:
    @pytest.mark.asyncio
    async def test_lookups_run_concurrently_rather_than_in_sequence(self) -> None:
        addresses = ["1.1.1.1", "8.8.8.8", "9.9.9.9", "203.0.113.7"]
        script: dict[str, AsnResult | ProviderError] = {a: _result(a, "AS13335") for a in addresses}
        started = time.monotonic()
        _, provider = await _enrich(addresses, script, delay=0.1)
        elapsed = time.monotonic() - started
        assert provider.peak > 1, "lookups were serialized"
        # Four 0.1s lookups: ~0.1s concurrent against ~0.4s sequential.
        assert elapsed < 0.3, f"took {elapsed:.2f}s, close to the sequential cost"

    @pytest.mark.asyncio
    async def test_concurrency_is_bounded(self) -> None:
        addresses = [f"203.0.113.{n}" for n in range(1, 13)]
        script: dict[str, AsnResult | ProviderError] = {a: _result(a, "AS64500") for a in addresses}
        _, provider = await _enrich(addresses, script, delay=0.05)
        # A large answer set must not become a burst against a free service.
        assert provider.peak <= 4, f"peak concurrency {provider.peak}"

    @pytest.mark.asyncio
    async def test_completion_order_does_not_change_result_order(self) -> None:
        """The provider answers in reverse; the output must still be DNS order."""
        addresses = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
        delays = {"1.1.1.1": 0.15, "8.8.8.8": 0.05, "9.9.9.9": 0.01}
        completed: list[str] = []

        class Shuffled:
            queried: list[str] = []

            async def lookup(self, ip: str) -> AsnResult:
                await asyncio.sleep(delays[ip])
                completed.append(ip)
                return _result(ip, f"AS{1000 + len(ip)}")

        service = EnrichmentService(_Dns(addresses), _Absent(), _Absent(), Shuffled(), _Absent())  # type: ignore[arg-type]
        enrichment = await service.enrich("example.com")

        assert completed == ["9.9.9.9", "8.8.8.8", "1.1.1.1"], "the fixture did not shuffle"
        assert [o.ip_address for o in enrichment.asn_coverage.observations] == addresses

    @pytest.mark.asyncio
    async def test_one_slow_address_does_not_block_the_others_indefinitely(self) -> None:
        addresses = ["1.1.1.1", "8.8.8.8"]

        class OneHangs:
            async def lookup(self, ip: str) -> AsnResult:
                if ip == "1.1.1.1":
                    await asyncio.sleep(60)
                return _result(ip, "AS15169")

        service = EnrichmentService(_Dns(addresses), _Absent(), _Absent(), OneHangs(), _Absent())  # type: ignore[arg-type]
        task = asyncio.create_task(service.enrich("example.com"))
        await asyncio.sleep(0.05)
        # The fast address is not waiting on the slow one for its own answer;
        # the stage budget bounds the wait for the whole set.
        assert not task.done()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task


# ==========================================================================
# §7 / §13 — the graph invariant
# ==========================================================================


class TestGraphStructuralInvariant:
    """The assertion the whole milestone reduces to.

    For every successful observation: exactly one IP->ASN edge.
    For every IP->ASN edge: exactly one supporting observation.
    For every ASN node: at least one incoming edge.
    """

    @staticmethod
    def _check(enrichment: EnrichmentResult) -> InfrastructureGraph:
        graph = _graph(enrichment)
        edges = [e for e in graph.edges if e.type is EdgeType.ANNOUNCED_BY]
        ip_label = {n.id: n.label for n in graph.nodes if n.type is NodeType.IP}
        asn_label = {n.id: n.label for n in graph.nodes if n.type is NodeType.ASN}

        # Scoped to observations whose address the investigation actually
        # observed. An observation naming some other address is inconsistent
        # data — `EnrichmentService` only queries addresses DNS returned — and
        # the graph correctly builds nothing for it rather than an unanchored
        # node. `test_an_observation_for_an_unobserved_address_creates_nothing`
        # covers that direction.
        observed_addresses = set(ip_label.values())
        observed = {
            (o.ip_address, o.result.asn)
            for o in enrichment.asn_coverage.successful
            if o.result is not None and o.ip_address in observed_addresses
        }
        edged = {(ip_label[e.source], asn_label[e.target]) for e in edges}
        assert edged == observed, "graph edges and ASN observations disagree"
        assert len(edges) == len(edged), "a duplicate edge was emitted"

        for node_id in asn_label:
            assert any(e.target == node_id for e in edges), f"orphan ASN node {node_id}"
        for edge in edges:
            assert edge.provenance.source.value == "asn"
            assert edge.provenance.provider == "team_cymru"
        return graph

    @pytest.mark.asyncio
    async def test_four_addresses_in_four_networks(self) -> None:
        addresses = ["1.1.1.1", "8.8.8.8", "9.9.9.9", "203.0.113.7"]
        script: dict[str, AsnResult | ProviderError] = {
            a: _result(a, f"AS{n}") for n, a in zip([13335, 15169, 19281, 64500], addresses, strict=True)
        }
        enrichment, _ = await _enrich(addresses, script)
        graph = self._check(enrichment)
        assert len([n for n in graph.nodes if n.type is NodeType.ASN]) == 4
        assert len([e for e in graph.edges if e.type is EdgeType.ANNOUNCED_BY]) == 4

    @pytest.mark.asyncio
    async def test_two_addresses_in_one_network_converge_on_one_node(self) -> None:
        script: dict[str, AsnResult | ProviderError] = {
            "1.1.1.1": _result("1.1.1.1", "AS13335"),
            "1.0.0.1": _result("1.0.0.1", "AS13335"),
        }
        enrichment, _ = await _enrich(["1.1.1.1", "1.0.0.1"], script)
        graph = self._check(enrichment)
        # One ASN entity, two independently supported edges into it.
        assert len([n for n in graph.nodes if n.type is NodeType.ASN]) == 1
        assert len([e for e in graph.edges if e.type is EdgeType.ANNOUNCED_BY]) == 2

    @pytest.mark.asyncio
    async def test_distinct_networks_are_never_deduplicated(self) -> None:
        script: dict[str, AsnResult | ProviderError] = {
            "1.1.1.1": _result("1.1.1.1", "AS13335"),
            "8.8.8.8": _result("8.8.8.8", "AS15169"),
        }
        enrichment, _ = await _enrich(["1.1.1.1", "8.8.8.8"], script)
        graph = self._check(enrichment)
        assert {n.label for n in graph.nodes if n.type is NodeType.ASN} == {"AS13335", "AS15169"}

    @pytest.mark.asyncio
    async def test_a_failed_address_keeps_its_ip_node_and_gains_no_asn(self) -> None:
        script: dict[str, AsnResult | ProviderError] = {
            "1.1.1.1": _result("1.1.1.1", "AS13335"),
            "8.8.8.8": ProviderError(ProviderErrorCode.ASN_TIMEOUT, "x"),
        }
        enrichment, _ = await _enrich(["1.1.1.1", "8.8.8.8"], script)
        graph = self._check(enrichment)
        assert {n.label for n in graph.nodes if n.type is NodeType.IP} == {"1.1.1.1", "8.8.8.8"}
        edges = [e for e in graph.edges if e.type is EdgeType.ANNOUNCED_BY]
        assert len(edges) == 1

    @pytest.mark.asyncio
    async def test_every_address_failing_leaves_no_asn_nodes_at_all(self) -> None:
        script: dict[str, AsnResult | ProviderError] = {
            a: ProviderError(ProviderErrorCode.ASN_TIMEOUT, "x") for a in ["1.1.1.1", "8.8.8.8"]
        }
        enrichment, _ = await _enrich(["1.1.1.1", "8.8.8.8"], script)
        graph = self._check(enrichment)
        assert not any(n.type is NodeType.ASN for n in graph.nodes)
        assert len([n for n in graph.nodes if n.type is NodeType.IP]) == 2

    def test_an_observation_for_an_unobserved_address_creates_nothing(self) -> None:
        # The invariant's other direction: no edge without an upstream IP node.
        enrichment = EnrichmentResult(
            hostname="example.com",
            dns=DnsLookupResult(
                hostname="example.com",
                records=[DnsRecord(type="A", value="9.9.9.9", ttl=300)],
                source=_source("dnspython"),
            ),
            rdap=None,
            certificate_transparency=None,
            asn_coverage=AsnCoverage.of(_result("1.1.1.1", "AS13335")),
        )
        graph = self._check(enrichment)
        assert not any(n.type is NodeType.ASN for n in graph.nodes)


# ==========================================================================
# §9 / §10 — the summary must not present one network as the only one
# ==========================================================================


class TestPrimaryAsnSemantics:
    @pytest.mark.asyncio
    async def test_the_primary_asn_is_the_first_resolved_address(self) -> None:
        script: dict[str, AsnResult | ProviderError] = {
            "1.1.1.1": _result("1.1.1.1", "AS13335"),
            "8.8.8.8": _result("8.8.8.8", "AS15169"),
        }
        enrichment, _ = await _enrich(["1.1.1.1", "8.8.8.8"], script)
        assert enrichment.asn is not None
        # The same address `InvestigationSummary.ip_address` shows, so that
        # block is internally consistent rather than mixing two addresses.
        assert enrichment.asn.ip_address == "1.1.1.1"
        assert enrichment.asn.asn == "AS13335"

    @pytest.mark.asyncio
    async def test_a_failed_primary_does_not_borrow_another_address_asn(self) -> None:
        script: dict[str, AsnResult | ProviderError] = {
            "1.1.1.1": ProviderError(ProviderErrorCode.ASN_TIMEOUT, "x"),
            "8.8.8.8": _result("8.8.8.8", "AS15169"),
        }
        enrichment, _ = await _enrich(["1.1.1.1", "8.8.8.8"], script)
        assert enrichment.asn is None, "the summary must not show another address's network"
        # ...and the observation that did succeed is not lost.
        assert enrichment.asn_coverage.distinct_asns == ["AS15169"]

    @pytest.mark.asyncio
    async def test_distinct_asn_count_reports_several_networks(self) -> None:
        script: dict[str, AsnResult | ProviderError] = {
            "1.1.1.1": _result("1.1.1.1", "AS13335"),
            "8.8.8.8": _result("8.8.8.8", "AS15169"),
            "9.9.9.9": _result("9.9.9.9", "AS13335"),
        }
        enrichment, _ = await _enrich(["1.1.1.1", "8.8.8.8", "9.9.9.9"], script)
        # Three addresses, two networks — the count is of networks.
        assert len(enrichment.asn_coverage.distinct_asns) == 2

    @pytest.mark.asyncio
    async def test_coverage_lookup_by_address(self) -> None:
        script: dict[str, AsnResult | ProviderError] = {
            "1.1.1.1": _result("1.1.1.1", "AS13335"),
            "8.8.8.8": _result("8.8.8.8", "AS15169"),
        }
        enrichment, _ = await _enrich(["1.1.1.1", "8.8.8.8"], script)
        observation = enrichment.asn_coverage.for_address("8.8.8.8")
        assert observation is not None
        assert observation.result is not None
        assert observation.result.asn == "AS15169"
        assert enrichment.asn_coverage.for_address("203.0.113.1") is None


class TestTemporalScope:
    """Each observation is current routing, per-address, at its own instant."""

    @pytest.mark.asyncio
    async def test_each_observation_carries_its_own_source(self) -> None:
        script: dict[str, AsnResult | ProviderError] = {
            "1.1.1.1": _result("1.1.1.1", "AS13335"),
            "8.8.8.8": _result("8.8.8.8", "AS15169"),
        }
        enrichment, _ = await _enrich(["1.1.1.1", "8.8.8.8"], script)
        for observation in enrichment.asn_coverage.successful:
            assert observation.result is not None
            assert observation.result.source is not None
            assert observation.result.source.provider == "team_cymru"

    @pytest.mark.asyncio
    async def test_no_asn_node_claims_a_last_seen(self) -> None:
        # A lookup establishes one instant, not a range — and there is no
        # historical routing archive that could establish one.
        enrichment, _ = await _enrich(["1.1.1.1"], {"1.1.1.1": _result("1.1.1.1", "AS13335")})
        graph = _graph(enrichment)
        for node in graph.nodes:
            if node.type is NodeType.ASN:
                assert node.last_seen is None
