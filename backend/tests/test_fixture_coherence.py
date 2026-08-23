"""Every mock investigation must describe one coherent domain.

The defect these cover is not "the data is fake" — in mock mode it is
supposed to be. It is that the fake data used to be *incoherent*: five
providers each hashed the hostname independently, so a single investigation
could report an address from one hash bucket, an ASN whose announced prefix
did not contain it, nameservers belonging to nobody in the story, and a
certificate for an unrelated issuer. Every value was deterministic and the
combination described no domain that could exist.

So these tests assert relationships *between* fields, and target-dependence
across investigations — the two properties a per-field hash cannot provide.
"""

from __future__ import annotations

import ipaddress

import pytest

from services.enrichment.models import EnrichmentResult
from services.enrichment.service import EnrichmentService
from tests.fixtures.simulated.asn_provider import MockAsnProvider
from tests.fixtures.simulated.ct_provider import MockCertificateTransparencyProvider
from tests.fixtures.simulated.dns_provider import MockDnsProvider
from tests.fixtures.simulated.fixtures import (
    fixture_for_address,
    named_fixture_hostnames,
    resolve_fixture,
)
from tests.fixtures.simulated.rdap_provider import MockRdapProvider
from tests.fixtures.simulated.tls_provider import MockTlsCertificateProvider

_SAMPLE_HOSTNAMES = (
    *named_fixture_hostnames(),
    "totally-unknown-thing.dev",
    "another-unrelated-domain.io",
    "login-secure-update.xyz",
    "google.com.login-verify.test",  # a lookalike, not google.com
)


def _service() -> EnrichmentService:
    return EnrichmentService(
        dns_provider=MockDnsProvider(),
        rdap_provider=MockRdapProvider(),
        certificate_provider=MockCertificateTransparencyProvider(),
        asn_provider=MockAsnProvider(),
        tls_provider=MockTlsCertificateProvider(),
    )


async def _enrich(hostname: str) -> EnrichmentResult:
    return await _service().enrich(hostname)


class TestInternalConsistency:
    @pytest.mark.parametrize("hostname", _SAMPLE_HOSTNAMES)
    async def test_the_resolved_address_falls_inside_the_reported_asn_prefix(self, hostname: str) -> None:
        """The single clearest incoherence in the old mocks: an IP announced
        by a network that does not contain it."""
        enrichment = await _enrich(hostname)
        assert enrichment.dns is not None and enrichment.asn is not None
        prefix = ipaddress.ip_network(enrichment.asn.prefix or "0.0.0.0/0", strict=False)
        assert ipaddress.ip_address(enrichment.asn.ip_address) in prefix

    @pytest.mark.parametrize("hostname", _SAMPLE_HOSTNAMES)
    async def test_asn_is_looked_up_for_an_address_dns_actually_returned(self, hostname: str) -> None:
        enrichment = await _enrich(hostname)
        assert enrichment.dns is not None and enrichment.asn is not None
        assert enrichment.asn.ip_address in enrichment.dns.ip_addresses

    @pytest.mark.parametrize("hostname", _SAMPLE_HOSTNAMES)
    async def test_dns_and_registry_agree_on_the_nameservers(self, hostname: str) -> None:
        enrichment = await _enrich(hostname)
        assert enrichment.dns is not None and enrichment.rdap is not None
        assert sorted(enrichment.dns.nameservers) == sorted(enrichment.rdap.nameservers)

    @pytest.mark.parametrize("hostname", _SAMPLE_HOSTNAMES)
    async def test_the_live_certificate_covers_the_hostname(self, hostname: str) -> None:
        enrichment = await _enrich(hostname)
        assert enrichment.live_tls is not None
        assert hostname in enrichment.live_tls.san_names

    @pytest.mark.parametrize("hostname", _SAMPLE_HOSTNAMES)
    async def test_registration_dates_are_ordered_and_match_the_reported_age(self, hostname: str) -> None:
        enrichment = await _enrich(hostname)
        rdap = enrichment.rdap
        assert rdap is not None and rdap.registered_on and rdap.expires_on and rdap.updated_on
        # `<=` on the first comparison deliberately: a domain registered days
        # ago and not touched since has `updated_on == registered_on`, which
        # is a real state and one the young-domain fixtures need to express.
        assert rdap.registered_on <= rdap.updated_on < rdap.expires_on
        assert rdap.domain_age_days is not None
        assert (rdap.source.retrieved_at - rdap.registered_on).days == rdap.domain_age_days

    @pytest.mark.parametrize("hostname", _SAMPLE_HOSTNAMES)
    async def test_certificate_validity_windows_are_ordered(self, hostname: str) -> None:
        enrichment = await _enrich(hostname)
        for certificate in (
            enrichment.live_tls.certificate if enrichment.live_tls else None,
            enrichment.certificate_transparency.certificate if enrichment.certificate_transparency else None,
        ):
            assert certificate is not None
            assert certificate.valid_from < certificate.valid_to

    @pytest.mark.parametrize("hostname", _SAMPLE_HOSTNAMES)
    async def test_a_self_signed_live_certificate_is_never_the_one_in_ct(self, hostname: str) -> None:
        """CT logs contain CA-issued certificates only, so a fixture that
        serves a self-signed certificate must have a different CT record —
        otherwise the fixtures assert something that cannot happen."""
        enrichment = await _enrich(hostname)
        live = enrichment.live_tls.certificate if enrichment.live_tls else None
        logged = enrichment.certificate_transparency.certificate if enrichment.certificate_transparency else None
        assert live is not None and logged is not None
        assert not logged.is_self_signed
        if live.is_self_signed:
            assert live.serial_number != logged.serial_number


class TestTargetDependence:
    """No value may be shared between unrelated targets."""

    @pytest.mark.parametrize(
        "extract",
        [
            pytest.param(lambda e: set(e.dns.ip_addresses), id="ip_addresses"),
            pytest.param(lambda e: {e.live_tls.certificate.serial_number}, id="live_certificate"),
            pytest.param(lambda e: {e.certificate_transparency.certificate.serial_number}, id="ct_certificate"),
        ],
    )
    async def test_two_unrelated_targets_share_no_evidence(self, extract) -> None:
        a = await _enrich("first-unrelated-domain.example")
        b = await _enrich("second-unrelated-domain.example")
        assert extract(a) and extract(b)
        assert extract(a).isdisjoint(extract(b))

    async def test_nameservers_are_shared_only_through_a_shared_operator(self) -> None:
        """Deliberately *not* asserted as disjoint. Two unrelated domains
        hosted by the same provider genuinely do share nameservers, and that
        shared infrastructure is a real signal the graph is meant to surface —
        suppressing it would make the fixtures less realistic, not more. What
        must hold is that the nameservers belong to the operator this target's
        own fixture names, never to some other target's."""
        for hostname in _SAMPLE_HOSTNAMES:
            enrichment = await _enrich(hostname)
            assert enrichment.dns is not None
            assert sorted(enrichment.dns.nameservers) == sorted(resolve_fixture(hostname).nameservers)

    async def test_a_lookalike_does_not_inherit_the_brand_it_imitates(self) -> None:
        """Exact-match resolution, not substring: the whole reason a fixture
        registry keyed on `in` would be dangerous."""
        google = await _enrich("google.com")
        lookalike = await _enrich("google.com.login-verify.test")

        assert google.dns is not None and lookalike.dns is not None
        assert set(google.dns.ip_addresses).isdisjoint(lookalike.dns.ip_addresses)
        assert set(google.dns.nameservers).isdisjoint(lookalike.dns.nameservers)
        assert google.rdap and lookalike.rdap
        assert google.rdap.registrar != lookalike.rdap.registrar
        assert google.asn and lookalike.asn
        assert google.asn.asn != lookalike.asn.asn

    async def test_a_www_prefix_resolves_to_the_same_infrastructure(self) -> None:
        """`www.google.com` is the same operator's infrastructure, and must
        not fall through to a generated fixture that says otherwise."""
        bare = await _enrich("google.com")
        www = await _enrich("www.google.com")
        assert bare.dns and www.dns
        assert bare.dns.ip_addresses == www.dns.ip_addresses
        assert bare.asn and www.asn and bare.asn.asn == www.asn.asn

    async def test_the_same_target_is_reproducible(self) -> None:
        first = await _enrich("reproducible.example")
        second = await _enrich("reproducible.example")
        assert first.dns and second.dns
        assert first.dns.ip_addresses == second.dns.ip_addresses
        assert first.rdap and second.rdap and first.rdap.registrar == second.rdap.registrar


class TestFixtureRegistryInvariants:
    @pytest.mark.parametrize("hostname", named_fixture_hostnames())
    def test_named_fixtures_are_self_consistent(self, hostname: str) -> None:
        """`DomainFixture.__post_init__` enforces this; the test makes a
        hand-edit that breaks it fail here rather than in an investigation."""
        fixture = resolve_fixture(hostname)
        assert fixture.hostname == hostname

    @pytest.mark.parametrize("hostname", _SAMPLE_HOSTNAMES)
    def test_every_address_maps_back_to_its_own_network(self, hostname: str) -> None:
        fixture = resolve_fixture(hostname)
        for address in fixture.ip_addresses:
            network = fixture_for_address(address)
            assert network.asn == fixture.asn
            assert network.asn_organization == fixture.asn_organization
