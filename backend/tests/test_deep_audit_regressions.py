"""Regressions from the pre-dataset deep audit.

Each was reproduced against the implementation before being fixed. They are
grouped by the invariant they protect rather than by module, because each one
was only visible by comparing two components that individually looked correct.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from domain.errors import InvalidUrlError
from domain.infrastructure.canonicalize import canonical_domain
from domain.infrastructure.models import CertificateInfo, DnsRecord
from providers.ct.interface import CertificateTransparencyResult
from providers.dns.interface import DnsLookupResult
from providers.source import EnrichmentSource
from services.enrichment.asn_coverage import AsnCoverage
from services.enrichment.models import EnrichmentResult
from services.graph.builder import GraphBuilder
from services.investigation.url_normalization import normalize_url
from utils.clock import FixedClock

_NOW = datetime(2026, 6, 1, tzinfo=UTC)


class TestHostnameReachesProvidersInTheFormTheyUnderstand:
    """An internationalized hostname was queried as percent-encoded UTF-8.

    `normalize_url` returned the raw Unicode form. dnspython IDNA-encodes
    internally so DNS happened to work, but the crt.sh query string and the
    RDAP path were built by percent-encoding that raw form — so `ехample.com`
    (Cyrillic) was looked up as `%D0%B5%D1%85ample.com`, a name in neither
    registry. Registration and certificate evidence came back wrong or empty
    for exactly the homograph domains this product exists to examine.
    """

    @pytest.mark.parametrize(
        "url,expected",
        [
            ("https://ехample.com/", "xn--ample-ywe6i.com"),  # Cyrillic е and х
            ("https://münchen.de/", "xn--mnchen-3ya.de"),
            ("https://xn--80ak6aa92e.com/", "xn--80ak6aa92e.com"),  # already punycode
            ("https://example.com/", "example.com"),
        ],
    )
    def test_the_hostname_is_ascii_after_normalization(self, url: str, expected: str) -> None:
        assert normalize_url(url).hostname == expected

    @pytest.mark.parametrize(
        "url",
        ["https://ехample.com/", "https://münchen.de/", "https://EXAMPLE.com./p", "https://example.com/"],
    )
    def test_the_queried_name_and_the_graph_identity_agree(self, url: str) -> None:
        """These disagreed: the graph canonicalized to punycode while the
        providers were handed Unicode, so the subject's node identity named a
        different domain from the one actually looked up."""
        hostname = normalize_url(url).hostname
        assert hostname == canonical_domain(hostname)

    def test_normalization_is_idempotent(self) -> None:
        once = normalize_url("https://ехample.com/path?q=1")
        twice = normalize_url(once.canonical)
        assert once.hostname == twice.hostname
        assert once.canonical == twice.canonical

    def test_an_unencodable_hostname_is_rejected_rather_than_passed_through(self) -> None:
        """Silently forwarding a name no provider can resolve reads downstream
        as "this domain has no records", which is a different claim."""
        with pytest.raises(InvalidUrlError):
            normalize_url("https://" + "ä" * 200 + ".com/")

    @pytest.mark.parametrize("hostname", ["exa\x00mple.com", "exa\x01mple.com", "exa\x7fmple.com"])
    def test_control_characters_in_a_hostname_are_rejected(self, hostname: str) -> None:
        """`isspace()` catches tabs and CRLF but not NUL or the other C0
        controls, which reached dnspython, the RDAP path and the crt.sh query
        string."""
        with pytest.raises(InvalidUrlError):
            normalize_url(f"https://{hostname}/")

    def test_an_ipv6_literal_is_left_alone(self) -> None:
        assert normalize_url("https://[2606:4700::1111]/").hostname == "2606:4700::1111"


class TestObservationTimestampsAreTemporallyPossible:
    """`first_seen` could be later than `last_seen`, and a far-future instant
    could be presented as an observation.

    `observed_at` is the CT log's own `entry_timestamp` — external data this
    service does not control. It was assigned to `first_seen` unconditionally
    while `last_seen` took our retrieval time.

    This is not only cosmetic: `ml.dataset.temporal.graph_at_time` filters
    training samples on `first_seen`, so a manipulated value changes which
    evidence a future model is allowed to see.
    """

    @staticmethod
    def _certificate_node(observed_at: datetime | None):  # noqa: ANN205
        certificate = CertificateInfo(
            issuer="CA",
            subject="example.com",
            valid_from=_NOW,
            valid_to=_NOW + timedelta(days=1),
            serial_number="1",
            is_self_signed=False,
            days_until_expiry=1,
        )
        enrichment = EnrichmentResult(
            hostname="example.com",
            dns=DnsLookupResult(
                hostname="example.com",
                records=[DnsRecord(type="A", value="1.2.3.4", ttl=1)],
                source=EnrichmentSource(provider="dns_resolver", retrieved_at=_NOW),
            ),
            rdap=None,
            asn_coverage=AsnCoverage(),
            live_tls=None,
            certificate_transparency=CertificateTransparencyResult(
                hostname="example.com",
                certificate=certificate,
                san_names=["example.com"],
                observed_at=observed_at,
                source=EnrichmentSource(provider="crt_sh", retrieved_at=_NOW),
            ),
        )
        graph = GraphBuilder(clock=FixedClock(_NOW)).build("example.com", enrichment)
        return next(n for n in graph.nodes if n.type.value == "tls_certificate")

    @pytest.mark.parametrize(
        "observed_at",
        [
            _NOW + timedelta(days=10),
            datetime(2030, 1, 1, tzinfo=UTC),
            _NOW,  # equal is not "before"
            datetime(2026, 5, 1),  # naive: comparison would raise
            None,
        ],
        ids=["after-retrieval", "far-future", "equal", "naive", "missing"],
    )
    def test_an_unusable_observation_time_falls_back_to_the_retrieval_time(
        self, observed_at: datetime | None
    ) -> None:
        node = self._certificate_node(observed_at)
        assert node.first_seen == _NOW
        assert node.last_seen is None

    def test_a_genuine_earlier_observation_is_still_preserved(self) -> None:
        """The fix must not discard the real case it exists to support."""
        earlier = _NOW - timedelta(days=10)
        node = self._certificate_node(earlier)
        assert node.first_seen == earlier
        assert node.last_seen == _NOW

    @pytest.mark.parametrize(
        "observed_at",
        [_NOW - timedelta(days=10), _NOW + timedelta(days=10), datetime(2030, 1, 1, tzinfo=UTC), None],
    )
    def test_first_seen_is_never_after_last_seen(self, observed_at: datetime | None) -> None:
        node = self._certificate_node(observed_at)
        if node.first_seen is not None and node.last_seen is not None:
            assert node.first_seen <= node.last_seen

    def test_no_node_claims_to_have_been_observed_in_the_future(self) -> None:
        node = self._certificate_node(datetime(2030, 1, 1, tzinfo=UTC))
        assert node.first_seen is not None and node.first_seen <= _NOW


class TestProviderRecordCountsMeanWhatTheySay:
    """A single certificate with 41 SANs was reported to the UI as "41 records".

    `_record_count` guessed by attribute name — the first of
    `records`/`certificates`/`san_names` that happened to be a list. Both
    certificate providers carry `san_names`, so the count that surfaced in the
    diagnostics panel was the number of names on one certificate, which reads
    as a number of certificates.
    """

    async def test_a_certificate_with_many_sans_counts_as_one_record(self) -> None:
        from services.enrichment.service import _record_count
        from tests.fixtures.simulated.tls_provider import MockTlsCertificateProvider

        result = await MockTlsCertificateProvider().inspect("google.com", ["1.2.3.4"])
        assert len(result.san_names) > 1, "fixture no longer exercises the multi-SAN case"
        assert _record_count(result) == 1

    async def test_dns_counts_its_records(self) -> None:
        from services.enrichment.service import _record_count
        from tests.fixtures.simulated.dns_provider import MockDnsProvider

        result = await MockDnsProvider().lookup("google.com")
        assert _record_count(result) == len(result.records)

    async def test_a_single_answer_provider_reports_no_count(self) -> None:
        """`None` means the question does not apply, not zero — counting RDAP's
        one indivisible answer would put "1 record" beside DNS's "8" as though
        they were the same unit."""
        from services.enrichment.service import _record_count
        from tests.fixtures.simulated.asn_provider import MockAsnProvider
        from tests.fixtures.simulated.rdap_provider import MockRdapProvider

        assert _record_count(await MockRdapProvider().lookup("google.com")) is None
        assert _record_count(await MockAsnProvider().lookup("1.2.3.4")) is None

    async def test_a_certificate_lookup_that_found_nothing_counts_zero(self) -> None:
        """Zero is what drives the `EMPTY` provider status, so it has to mean
        "looked and found no certificate" rather than "no SANs"."""
        from datetime import UTC, datetime

        from providers.ct.interface import CertificateTransparencyResult
        from services.enrichment.service import _record_count

        empty = CertificateTransparencyResult(
            hostname="example.com",
            certificate=None,
            san_names=[],
            source=EnrichmentSource(provider="crt_sh", retrieved_at=datetime(2026, 6, 1, tzinfo=UTC)),
        )
        assert _record_count(empty) == 0
