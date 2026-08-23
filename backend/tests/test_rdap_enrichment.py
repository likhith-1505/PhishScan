"""RDAP registration enrichment: bootstrap, parsing, and failure semantics.

The guarantee: a registry answer is REAL, CORRECTLY PARSED, PROVENANCED, and
kept distinct from a registry *failure*. Nothing here touches the network —
bootstrap and domain responses are served from `httpx.MockTransport`.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest

from providers.errors import ProviderError, ProviderErrorCode
from providers.rdap.client import RealRdapProvider
from providers.rdap.interface import RdapRegistrationStatus
from services.enrichment.asn_coverage import AsnCoverage
from utils.clock import FixedClock

_NOW = datetime(2026, 6, 1, tzinfo=UTC)

# Shaped like the real IANA registry: keyed on the single TLD label, which is
# what RFC 7484 specifies. `.co.uk` is not a key there — `.uk` is.
_BOOTSTRAP: dict[str, Any] = {
    "version": "1.0",
    "services": [
        [["com", "net"], ["https://rdap.verisign.test/com/v1/"]],
        [["org"], ["https://rdap.pir.test/rdap/"]],
        [["uk"], ["https://rdap.nominet.test/uk/"]],
        [["dev"], ["https://pubapi.registry.test/rdap/"]],
    ],
}


def _provider(
    domain_handler,  # noqa: ANN001
    bootstrap: Any = _BOOTSTRAP,
    bootstrap_status: int = 200,
) -> RealRdapProvider:
    def handler(request: httpx.Request) -> httpx.Response:
        if "bootstrap" in str(request.url):
            if bootstrap_status != 200:
                return httpx.Response(bootstrap_status, content=b"")
            return httpx.Response(200, json=bootstrap)
        return domain_handler(request)

    return RealRdapProvider(
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        bootstrap_url="https://bootstrap.test/dns.json",
        clock=FixedClock(_NOW),
        retry_backoff_seconds=0.0,
    )


def _json(body: Any, status: int = 200):  # noqa: ANN202
    return lambda _request: httpx.Response(status, json=body)


class TestBootstrapAndTldSelection:
    @pytest.mark.parametrize(
        "hostname,expected_origin",
        [
            ("example.com", "https://rdap.verisign.test/com/v1/domain/example.com"),
            ("example.net", "https://rdap.verisign.test/com/v1/domain/example.net"),
            ("example.org", "https://rdap.pir.test/rdap/domain/example.org"),
            ("example.dev", "https://pubapi.registry.test/rdap/domain/example.dev"),
            # RFC 7484 keys the registry on the single TLD label, so a
            # `.co.uk` domain correctly bootstraps via `.uk`. This is *not* a
            # registered-domain calculation and must not become one — that
            # needs a public suffix list.
            ("foo.example.co.uk", "https://rdap.nominet.test/uk/domain/foo.example.co.uk"),
        ],
    )
    async def test_the_right_server_is_selected_for_the_tld(
        self, hostname: str, expected_origin: str
    ) -> None:
        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url))
            return httpx.Response(200, json={})

        await _provider(handler).lookup(hostname)
        assert seen == [expected_origin]

    async def test_a_tld_with_no_rdap_service_is_not_reported_as_an_outage(self) -> None:
        with pytest.raises(ProviderError) as exc_info:
            await _provider(_json({})).lookup("example.de")
        assert exc_info.value.code is ProviderErrorCode.RDAP_TLD_NOT_SUPPORTED

    async def test_an_unreachable_bootstrap_is_an_outage(self) -> None:
        """Distinct from the case above: here we could not learn *whether* the
        TLD is supported."""
        with pytest.raises(ProviderError) as exc_info:
            await _provider(_json({}), bootstrap_status=503).lookup("example.com")
        assert exc_info.value.code is ProviderErrorCode.RDAP_UNAVAILABLE

    async def test_a_malformed_bootstrap_entry_does_not_take_the_registry_down(self) -> None:
        broken = {"services": [["not-a-pair"], [["com"], ["https://rdap.verisign.test/com/v1/"]], []]}
        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url))
            return httpx.Response(200, json={})

        await _provider(handler, bootstrap=broken).lookup("example.com")
        assert seen == ["https://rdap.verisign.test/com/v1/domain/example.com"]

    async def test_the_bootstrap_is_fetched_once_across_concurrent_lookups(self) -> None:
        fetches = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal fetches
            if "bootstrap" in str(request.url):
                fetches += 1
                return httpx.Response(200, json=_BOOTSTRAP)
            return httpx.Response(200, json={})

        provider = RealRdapProvider(
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
            bootstrap_url="https://bootstrap.test/dns.json",
            clock=FixedClock(_NOW),
            retry_backoff_seconds=0.0,
        )
        await asyncio.gather(*(provider.lookup(h) for h in ["a.com", "b.org", "c.com", "d.org"]))
        assert fetches == 1, "the double-checked lock should collapse concurrent bootstrap fetches"

    async def test_the_bootstrap_cache_cannot_contaminate_another_tld(self) -> None:
        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url))
            return httpx.Response(200, json={})

        provider = _provider(handler)
        for hostname in ("a.com", "b.org", "c.com", "d.org"):
            await provider.lookup(hostname)

        assert [u.split("/domain/")[0] for u in seen] == [
            "https://rdap.verisign.test/com/v1",
            "https://rdap.pir.test/rdap",
            "https://rdap.verisign.test/com/v1",
            "https://rdap.pir.test/rdap",
        ]


class TestQueryConstruction:
    @pytest.mark.parametrize(
        "hostname", ["example.com", "xn--mnchen-3ya.com", "a.b.example.com", "example.com"]
    )
    async def test_the_hostname_is_sent_as_given_in_the_path(self, hostname: str) -> None:
        """`NormalizedUrl.hostname` is already lowercased, root-dot stripped and
        an A-label by the time it reaches here — see `test_url_identity.py`.
        This provider must not re-encode it."""
        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url))
            return httpx.Response(200, json={})

        await _provider(handler).lookup(hostname)
        assert seen[0].endswith(f"/domain/{hostname}")
        assert "%" not in seen[0].split("/domain/")[1]

    async def test_the_rdap_accept_header_is_sent(self) -> None:
        seen: list[httpx.Headers] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.headers)
            return httpx.Response(200, json={})

        await _provider(handler).lookup("example.com")
        assert seen[0]["accept"] == "application/rdap+json"

    async def test_the_server_origin_comes_only_from_bootstrap_data(self) -> None:
        """A hostname reaches the path, never the origin. The origin is
        IANA-published data fetched over HTTPS."""
        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url))
            return httpx.Response(200, json={})

        await _provider(handler).lookup("example.com")
        assert seen[0].startswith("https://rdap.verisign.test/")


class TestResponseStatusSemantics:
    async def test_a_404_is_a_definitive_not_registered_result(self) -> None:
        result = await _provider(_json({}, 404)).lookup("nope.com")
        assert result.registration_status is RdapRegistrationStatus.NOT_REGISTERED
        assert result.registrar is None
        assert result.registered_on is None
        assert result.nameservers == []

    async def test_a_successful_lookup_is_marked_registered(self) -> None:
        result = await _provider(_json({"objectClassName": "domain"})).lookup("example.com")
        assert result.registration_status is RdapRegistrationStatus.REGISTERED

    @pytest.mark.parametrize("status", [429, 500, 502, 503, 403])
    async def test_server_errors_are_outages_not_missing_registration(self, status: int) -> None:
        with pytest.raises(ProviderError) as exc_info:
            await _provider(_json({}, status)).lookup("example.com")
        assert exc_info.value.code is ProviderErrorCode.RDAP_UNAVAILABLE

    async def test_a_timeout_is_a_timeout(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.TimeoutException("timed out")

        with pytest.raises(ProviderError) as exc_info:
            await _provider(handler).lookup("example.com")
        assert exc_info.value.code is ProviderErrorCode.RDAP_TIMEOUT

    @pytest.mark.parametrize(
        "body,content_type",
        [(b"<html>not json</html>", "text/html"), (b"[1,2,3]", "application/json")],
    )
    async def test_a_structurally_wrong_response_is_a_parse_failure(
        self, body: bytes, content_type: str
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=body, headers={"content-type": content_type})

        with pytest.raises(ProviderError) as exc_info:
            await _provider(handler).lookup("example.com")
        assert exc_info.value.code is ProviderErrorCode.RDAP_INVALID_RESPONSE

    async def test_a_second_server_is_tried_when_the_first_is_down(self) -> None:
        bootstrap = {"services": [[["com"], ["https://down.test/", "https://up.test/"]]]}
        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url))
            if "down.test" in str(request.url):
                return httpx.Response(503)
            return httpx.Response(200, json={"objectClassName": "domain"})

        result = await _provider(handler, bootstrap=bootstrap).lookup("example.com")
        assert result.registration_status is RdapRegistrationStatus.REGISTERED
        assert any("up.test" in u for u in seen)


class TestEventExtraction:
    @staticmethod
    def _events(*pairs: tuple[str, str]) -> dict[str, Any]:
        return {"events": [{"eventAction": a, "eventDate": d} for a, d in pairs]}

    async def test_events_are_selected_by_action_not_position(self) -> None:
        body = self._events(
            ("expiration", "2027-01-01T00:00:00Z"),
            ("last changed", "2025-06-01T00:00:00Z"),
            ("registration", "2020-01-01T00:00:00Z"),
        )
        result = await _provider(_json(body)).lookup("example.com")

        assert result.registered_on == datetime(2020, 1, 1, tzinfo=UTC)
        assert result.expires_on == datetime(2027, 1, 1, tzinfo=UTC)
        assert result.updated_on == datetime(2025, 6, 1, tzinfo=UTC)

    @pytest.mark.parametrize(
        "value,expected",
        [
            ("2020-01-01T00:00:00Z", datetime(2020, 1, 1, tzinfo=UTC)),
            ("2001-01-13T00:12:14.754Z", datetime(2001, 1, 13, 0, 12, 14, 754000, tzinfo=UTC)),
            ("2020-01-01T00:00:00+00:00", datetime(2020, 1, 1, tzinfo=UTC)),
        ],
    )
    async def test_real_world_timestamp_formats_parse(self, value: str, expected: datetime) -> None:
        result = await _provider(_json(self._events(("registration", value)))).lookup("example.com")
        assert result.registered_on == expected

    @pytest.mark.parametrize("value", ["not-a-date", "", "2020-13-45T99:99:99Z"])
    async def test_a_malformed_timestamp_is_dropped_not_guessed(self, value: str) -> None:
        result = await _provider(_json(self._events(("registration", value)))).lookup("example.com")
        assert result.registered_on is None
        assert result.domain_age_days is None

    async def test_missing_events_leave_every_date_absent(self) -> None:
        result = await _provider(_json({"objectClassName": "domain"})).lookup("example.com")
        assert (result.registered_on, result.expires_on, result.updated_on) == (None, None, None)

    async def test_domain_age_is_derived_from_the_registration_event(self) -> None:
        body = self._events(("registration", "2025-06-01T00:00:00Z"))
        result = await _provider(_json(body)).lookup("example.com")
        assert result.domain_age_days == 365


class TestTimestampSemantics:
    async def test_the_source_timestamp_is_when_we_asked_not_when_the_domain_was_registered(self) -> None:
        """`retrieved_at` is an observation instant; `registered_on` is a
        registry fact about the past. Feeding a registry date into the graph as
        an observation timestamp is precisely the class of defect the temporal
        pipeline already suffered."""
        body = {"events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"}]}
        result = await _provider(_json(body)).lookup("example.com")

        assert result.source is not None
        assert result.source.retrieved_at == _NOW
        assert result.registered_on == datetime(1995, 8, 14, 4, tzinfo=UTC)
        assert result.source.retrieved_at != result.registered_on

    async def test_the_registrar_node_is_dated_by_observation_not_registration(self) -> None:
        from services.enrichment.models import EnrichmentResult
        from services.graph.builder import GraphBuilder

        body = {
            "events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"}],
            "entities": [
                {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Registrar Inc."]]]}
            ],
        }
        rdap = await _provider(_json(body)).lookup("example.com")
        graph = GraphBuilder(clock=FixedClock(_NOW)).build(
            "example.com",
            EnrichmentResult(
                hostname="example.com", dns=None, rdap=rdap, certificate_transparency=None,
                asn_coverage=AsnCoverage(), live_tls=None,
            ),
        )
        registrar = next(n for n in graph.nodes if n.type.value == "registrar")
        assert registrar.first_seen == _NOW, "a 1995 registry date must not become an observation instant"
        assert registrar.provenance.source.value == "rdap"


class TestEntityExtraction:
    @staticmethod
    def _entity(roles: list[str], name: str, **extra: Any) -> dict[str, Any]:
        return {"roles": roles, "vcardArray": ["vcard", [["fn", {}, "text", name]]], **extra}

    async def test_the_registrar_role_is_what_identifies_the_registrar(self) -> None:
        body = {
            "entities": [
                self._entity(["registrant"], "Registrant Org"),
                self._entity(["abuse"], "Abuse Desk"),
                self._entity(["technical"], "Tech Contact"),
                self._entity(
                    ["registrar"],
                    "Real Registrar Inc.",
                    publicIds=[{"type": "IANA Registrar ID", "identifier": "292"}],
                ),
            ]
        }
        result = await _provider(_json(body)).lookup("example.com")
        assert result.registrar == "Real Registrar Inc."
        assert result.registrar_id == "292"

    @pytest.mark.parametrize("role", ["registrant", "abuse", "technical", "administrative", "billing"])
    async def test_a_non_registrar_entity_is_never_mistaken_for_the_registrar(self, role: str) -> None:
        result = await _provider(_json({"entities": [self._entity([role], "Not The Registrar")]})).lookup(
            "example.com"
        )
        assert result.registrar is None

    async def test_a_redacted_registrant_is_absent_not_invented(self) -> None:
        """Registrant data is redacted for most domains under GDPR. Absent is
        the honest representation; nothing is inferred from other entities."""
        body = {"entities": [self._entity(["registrar"], "Registrar Inc.")]}
        result = await _provider(_json(body)).lookup("example.com")
        assert result.registrant_organization is None
        assert result.registrar == "Registrar Inc."

    async def test_missing_optional_structures_degrade_safely(self) -> None:
        for body in (
            {"entities": [{"roles": ["registrar"]}]},  # no vcard
            {"entities": [{"roles": ["registrar"], "vcardArray": ["vcard"]}]},  # truncated vcard
            {"entities": ["not-a-dict", None, 5]},
            {"entities": {}},
        ):
            result = await _provider(_json(body)).lookup("example.com")
            assert result.registrar is None


class TestNameserversAndStatus:
    async def test_nameservers_are_normalised_and_deduplicated(self) -> None:
        """Normalized identically to DNS nameserver values, so RDAP and DNS
        cannot produce two identities for one nameserver."""
        body = {
            "nameservers": [
                {"ldhName": "NS1.EXAMPLE.COM."},
                {"ldhName": "ns1.example.com"},
                {"ldhName": "ns2.example.com."},
            ]
        }
        result = await _provider(_json(body)).lookup("example.com")
        assert result.nameservers == ["ns1.example.com", "ns2.example.com"]

    async def test_malformed_nameserver_entries_are_skipped(self) -> None:
        body = {"nameservers": [{"noLdhName": 1}, "string", None, {"ldhName": ""}, {"ldhName": "ok.example.com"}]}
        result = await _provider(_json(body)).lookup("example.com")
        assert result.nameservers == ["ok.example.com"]

    async def test_registry_status_is_preserved_verbatim_as_evidence(self) -> None:
        """Registry status is an observation, not threat intelligence.
        `clientTransferProhibited` is a normal lock on well-managed domains."""
        body = {"status": ["client transfer prohibited", "client delete prohibited"]}
        result = await _provider(_json(body)).lookup("example.com")
        assert result.status == ["client transfer prohibited", "client delete prohibited"]

    async def test_a_restrictive_status_produces_no_finding_on_its_own(self) -> None:
        from domain.infrastructure.models import InfrastructureGraph
        from domain.investigation.url import NormalizedUrl
        from domain.models.detection import SemanticSignal
        from services.enrichment.models import EnrichmentResult
        from services.findings.engine import FindingEngine

        body = {
            "status": ["client transfer prohibited", "server delete prohibited"],
            "entities": [
                {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Registrar Inc."]]]}
            ],
            "events": [{"eventAction": "registration", "eventDate": "2005-01-01T00:00:00Z"}],
        }
        rdap = await _provider(_json(body)).lookup("example.com")
        url = NormalizedUrl(
            original="https://example.com", scheme="https", hostname="example.com",
            port=None, path="", query=None, canonical="https://example.com",
        )
        findings = FindingEngine().generate(
            url,
            EnrichmentResult(
                hostname="example.com", dns=None, rdap=rdap, certificate_transparency=None,
                asn_coverage=AsnCoverage(), live_tls=None,
            ),
            InfrastructureGraph(nodes=[], edges=[]),
            SemanticSignal(score=0.0, confidence=None, features=[]),
        )
        titles = [f.title for f in findings]
        assert not any("status" in t.lower() or "prohibited" in t.lower() for t in titles)


class TestNoCrossDomainContamination:
    async def test_concurrent_lookups_keep_each_domains_registrar(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            domain = str(request.url).split("/domain/")[-1]
            return httpx.Response(
                200,
                json={
                    "entities": [
                        {
                            "roles": ["registrar"],
                            "vcardArray": ["vcard", [["fn", {}, "text", f"Registrar for {domain}"]]],
                        }
                    ],
                    "nameservers": [{"ldhName": f"ns1.{domain}"}],
                },
            )

        provider = _provider(handler)
        hostnames = ["a.com", "b.org", "c.com", "a.com", "d.org"]
        results = await asyncio.gather(*(provider.lookup(h) for h in hostnames))

        for hostname, result in zip(hostnames, results, strict=True):
            assert result.hostname == hostname
            assert result.registrar == f"Registrar for {hostname}"
            assert result.nameservers == [f"ns1.{hostname}"]

    def test_the_module_holds_no_mutable_state(self) -> None:
        import providers.rdap.client as module

        mutable = [
            name
            for name, value in vars(module).items()
            if not name.startswith("_") and isinstance(value, list | dict | set)
        ]
        assert mutable == []
