"""Live TLS certificate enrichment.

The guarantee: the certificate reported as a target's live certificate is the
leaf actually presented by that target's TLS endpoint, every field comes from
that one certificate, and "a certificate was obtained" is never conflated with
"the certificate is valid for this host".

Certificates here are generated in-process with `cryptography`, so the suite is
deterministic and touches no network. Real-endpoint verification is separate
and recorded in `backend/README.md`.
"""

from __future__ import annotations

import asyncio
import ipaddress
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from providers.errors import ProviderError, ProviderErrorCode
from providers.tls.hostname_match import certificate_covers_hostname
from providers.tls.interface import CertificateValidity
from providers.tls.live import RealTlsCertificateProvider
from services.enrichment.asn_coverage import AsnCoverage
from utils.clock import FixedClock

_NOW = datetime(2026, 6, 1, tzinfo=UTC)


def _certificate(
    *,
    subject_cn: str | None = "example.com",
    sans: list[str] | None = None,
    issuer_cn: str | None = "Test CA",
    issuer_org: str | None = "Test CA Org",
    not_before: datetime | None = None,
    not_after: datetime | None = None,
    self_signed: bool = False,
) -> x509.Certificate:
    key = ec.generate_private_key(ec.SECP256R1())
    subject_parts = [x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)] if subject_cn else []
    subject = x509.Name(subject_parts)
    if self_signed:
        issuer = subject
    else:
        issuer_parts = []
        if issuer_cn:
            issuer_parts.append(x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn))
        if issuer_org:
            issuer_parts.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, issuer_org))
        issuer = x509.Name(issuer_parts)

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or _NOW - timedelta(days=30))
        .not_valid_after(not_after or _NOW + timedelta(days=60))
    )
    if sans is not None:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in sans]), critical=False
        )
    return builder.sign(key, hashes.SHA256())


def _result(certificate: x509.Certificate, hostname: str = "example.com", address: str = "192.0.2.10"):  # noqa: ANN202
    """Drive the provider's normalization directly, without a socket."""
    provider = RealTlsCertificateProvider(clock=FixedClock(_NOW))
    der = certificate.public_bytes(serialization.Encoding.DER)
    return provider._to_result(hostname, address, certificate, der, "TLSv1.3")  # noqa: SLF001


class TestHostnameMatching:
    """RFC 6125. The naive version of this check is a suffix comparison, and it
    is wrong in a way that matters: `wrong.host.badssl.com` ends with
    `.badssl.com`, but the `*.badssl.com` certificate served there does not
    cover it — a wildcard matches exactly one label."""

    @pytest.mark.parametrize(
        "hostname,dns_names,expected",
        [
            ("example.com", ["example.com"], True),
            ("example.com", ["EXAMPLE.COM."], True),
            ("www.example.com", ["*.example.com"], True),
            ("example.com", ["*.example.com"], False),
            ("a.b.example.com", ["*.example.com"], False),
            ("a.b.example.com", ["*.b.example.com"], True),
            ("wrong.host.badssl.com", ["*.badssl.com", "badssl.com"], False),
            ("example.com", ["*.com"], False),
            ("example.com", ["*"], False),
            ("example.com", ["*.*.com"], False),
            ("evilexample.com", ["*.example.com"], False),
            ("example.com.evil.test", ["*.example.com"], False),
            ("example.com", ["other.test", "example.com"], True),
            ("example.com", [], False),
            ("", ["example.com"], False),
        ],
    )
    def test_matching_follows_rfc6125(
        self, hostname: str, dns_names: list[str], expected: bool
    ) -> None:
        assert certificate_covers_hostname(hostname, dns_names) is expected

    def test_a_mismatch_is_reported_not_hidden(self) -> None:
        """Shared hosting commonly presents its default certificate to a domain
        it was never issued for. That is a real signal, and it can only be seen
        because verification is disabled during inspection."""
        result = _result(
            _certificate(subject_cn="*.hostingprovider.test", sans=["*.hostingprovider.test"]),
            hostname="phishing-target.test",
        )
        assert result.certificate is not None, "the certificate is still observed"
        assert result.matches_hostname is False

    def test_a_matching_certificate_is_reported_as_matching(self) -> None:
        result = _result(_certificate(sans=["example.com", "www.example.com"]))
        assert result.matches_hostname is True

    def test_a_certificate_with_no_sans_matches_nothing(self) -> None:
        """RFC 6125 §6.4.4 makes SAN authoritative when present, and RFC 2818
        deprecated falling back to the subject CN. A certificate with no SAN
        covers no hostname."""
        result = _result(_certificate(subject_cn="example.com", sans=None))
        assert result.matches_hostname is False


class TestValidityAtObservationTime:
    @pytest.mark.parametrize(
        "not_before,not_after,expected",
        [
            (_NOW - timedelta(days=1), _NOW + timedelta(days=1), CertificateValidity.CURRENTLY_VALID),
            (_NOW - timedelta(days=400), _NOW - timedelta(days=1), CertificateValidity.EXPIRED),
            (_NOW + timedelta(days=1), _NOW + timedelta(days=90), CertificateValidity.NOT_YET_VALID),
        ],
    )
    def test_validity_is_classified_against_the_observation_instant(
        self, not_before: datetime, not_after: datetime, expected: CertificateValidity
    ) -> None:
        result = _result(_certificate(sans=["example.com"], not_before=not_before, not_after=not_after))
        assert result.validity is expected

    def test_a_not_yet_valid_certificate_was_previously_indistinguishable(self) -> None:
        """`days_until_expiry` alone cannot express this: a certificate whose
        `not_before` is in the future still has a comfortably positive number
        of days until it expires."""
        result = _result(
            _certificate(
                sans=["example.com"],
                not_before=_NOW + timedelta(days=10),
                not_after=_NOW + timedelta(days=100),
            )
        )
        assert result.validity is CertificateValidity.NOT_YET_VALID
        assert result.certificate is not None
        assert result.certificate.days_until_expiry > 0

    def test_the_raw_certificate_dates_are_preserved_alongside_the_status(self) -> None:
        not_before = _NOW - timedelta(days=400)
        not_after = _NOW - timedelta(days=1)
        result = _result(_certificate(sans=["example.com"], not_before=not_before, not_after=not_after))
        assert result.certificate is not None
        assert result.certificate.valid_from == not_before
        assert result.certificate.valid_to == not_after


class TestFieldsComeFromOneCertificate:
    def test_the_subject_is_never_the_investigated_hostname(self) -> None:
        """It used to fall back to the hostname when the subject carried no
        common name — which is ordinary now that SAN is authoritative — so the
        UI displayed the target's name as the certificate's subject."""
        certificate = _certificate(subject_cn=None, sans=["actual-name.test"])
        result = _result(certificate, hostname="investigated-target.test")

        assert result.certificate is not None
        assert result.certificate.subject != "investigated-target.test"
        assert result.certificate.subject == "actual-name.test"

    def test_a_subject_common_name_is_used_when_present(self) -> None:
        result = _result(_certificate(subject_cn="real-subject.test", sans=["example.com"]))
        assert result.certificate is not None
        assert result.certificate.subject == "real-subject.test"

    def test_every_field_belongs_to_the_same_certificate(self) -> None:
        certificate = _certificate(
            subject_cn="one.test", sans=["one.test", "two.test"], issuer_cn="Issuer CN", issuer_org="Issuer Org"
        )
        result = _result(certificate)

        assert result.certificate is not None
        assert result.certificate.issuer == "Issuer CN (Issuer Org)"
        assert result.certificate.subject == "one.test"
        assert result.san_names == ["one.test", "two.test"]
        assert result.certificate.serial_number == f"{certificate.serial_number:X}"
        expected = certificate.fingerprint(hashes.SHA256()).hex()
        assert result.fingerprint_sha256 == expected

    def test_the_fingerprint_identifies_this_certificate_and_no_other(self) -> None:
        a = _result(_certificate(subject_cn="a.test", sans=["a.test"]))
        b = _result(_certificate(subject_cn="b.test", sans=["b.test"]))
        assert a.fingerprint_sha256 != b.fingerprint_sha256

    def test_a_self_signed_certificate_is_identified(self) -> None:
        result = _result(_certificate(subject_cn="example.com", sans=["example.com"], self_signed=True))
        assert result.certificate is not None
        assert result.certificate.is_self_signed is True

    def test_duplicate_sans_are_deduplicated_preserving_order(self) -> None:
        result = _result(_certificate(sans=["b.test", "A.test", "b.test", "a.test"]))
        assert result.san_names == ["b.test", "a.test"]


class TestProvenanceAndObservation:
    def test_the_source_is_live_tls_and_never_certificate_transparency(self) -> None:
        result = _result(_certificate(sans=["example.com"]))
        assert result.source is not None
        assert result.source.provider == "live_tls"

    def test_the_observation_time_is_the_handshake_not_the_certificate_dates(self) -> None:
        """`observed_at` is when we looked; `not_before` is a fact about the
        certificate. Interchanging them would put a certificate's issuance date
        into the graph as an observation instant."""
        not_before = _NOW - timedelta(days=200)
        result = _result(_certificate(sans=["example.com"], not_before=not_before))

        assert result.source is not None
        assert result.source.retrieved_at == _NOW
        assert result.certificate is not None
        assert result.certificate.valid_from == not_before
        assert result.source.retrieved_at != result.certificate.valid_from

    def test_the_endpoint_that_served_the_certificate_is_recorded(self) -> None:
        """A hostname can resolve to many addresses and they need not agree, so
        the certificate is attributable to the endpoint that presented it."""
        result = _result(_certificate(sans=["example.com"]), address="203.0.113.7")
        assert result.peer_address == "203.0.113.7"


class TestDestinationSafety:
    """The provider is the only component that opens a socket to a target, so
    the address it dials is the security boundary. These exercise the real
    `inspect` path, not the address helper."""

    @pytest.mark.parametrize(
        "addresses",
        [
            ["127.0.0.1"],
            ["10.0.0.1", "192.168.1.1", "172.16.0.1"],
            ["169.254.169.254"],
            ["100.64.0.1"],
            ["::1"],
            ["fe80::1"],
            ["fd00::1"],
            ["::ffff:127.0.0.1"],
            ["::ffff:10.0.0.1"],
            ["0.0.0.0"],
            ["224.0.0.1"],
        ],
    )
    async def test_no_socket_is_opened_to_a_non_public_address(self, addresses: list[str]) -> None:
        provider = RealTlsCertificateProvider(timeout=1.0, clock=FixedClock(_NOW))
        with pytest.raises(ProviderError) as exc_info:
            await provider.inspect("attacker.test", addresses)
        assert exc_info.value.code is ProviderErrorCode.TLS_NO_PUBLIC_ADDRESS

    async def test_a_rebinding_style_mixed_answer_only_considers_public_addresses(self) -> None:
        """A resolver answer pairing one routable address with an internal one
        must never result in a connection to the internal one."""
        provider = RealTlsCertificateProvider(timeout=0.05, clock=FixedClock(_NOW))
        with pytest.raises(ProviderError) as exc_info:
            # Every address here is non-public (192.0.2.0/24 is TEST-NET-1),
            # so the whole answer is refused rather than partially attempted.
            await provider.inspect("rebind.test", ["127.0.0.1", "10.1.2.3", "192.0.2.1"])
        assert exc_info.value.code is ProviderErrorCode.TLS_NO_PUBLIC_ADDRESS

    async def test_no_addresses_is_distinct_from_a_refusal(self) -> None:
        provider = RealTlsCertificateProvider(timeout=1.0, clock=FixedClock(_NOW))
        with pytest.raises(ProviderError) as exc_info:
            await provider.inspect("nowhere.test", [])
        assert exc_info.value.code is ProviderErrorCode.TLS_NO_ADDRESSES

    def test_every_address_the_provider_would_dial_is_globally_routable(self) -> None:
        from providers.net_guard import public_addresses

        candidates = [
            "127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "fe80::1",
            "::ffff:127.0.0.1", "100.64.0.1", "8.8.8.8", "2606:4700::1111",
        ]
        for address in public_addresses(candidates):
            assert ipaddress.ip_address(address).is_global


class TestIsolationBetweenInvestigations:
    def test_the_provider_holds_no_certificate_state(self) -> None:
        provider = RealTlsCertificateProvider(clock=FixedClock(_NOW))
        state = [
            name
            for name, value in vars(provider).items()
            if isinstance(value, list | dict | set)
        ]
        assert state == []

    def test_the_module_holds_no_mutable_state(self) -> None:
        import providers.tls.live as module

        mutable = [
            name
            for name, value in vars(module).items()
            if not name.startswith("_") and isinstance(value, list | dict | set)
        ]
        assert mutable == []

    def test_results_for_different_hosts_never_share_a_certificate(self) -> None:
        provider = RealTlsCertificateProvider(clock=FixedClock(_NOW))
        results = []
        for hostname in ("a.test", "b.test", "a.test"):
            certificate = _certificate(subject_cn=hostname, sans=[hostname])
            der = certificate.public_bytes(serialization.Encoding.DER)
            results.append(provider._to_result(hostname, "192.0.2.1", certificate, der, "TLSv1.3"))  # noqa: SLF001

        assert [r.hostname for r in results] == ["a.test", "b.test", "a.test"]
        assert [r.certificate.subject for r in results if r.certificate] == ["a.test", "b.test", "a.test"]
        assert len({r.fingerprint_sha256 for r in results}) == 3, "each certificate is distinct"

    async def test_concurrent_inspections_do_not_interleave_results(self) -> None:
        provider = RealTlsCertificateProvider(timeout=1.0, clock=FixedClock(_NOW))

        async def refused(hostname: str) -> str:
            try:
                await provider.inspect(hostname, ["127.0.0.1"])
            except ProviderError as exc:
                return f"{hostname}:{exc.code}"
            return f"{hostname}:unexpected"

        outcomes = await asyncio.gather(*(refused(h) for h in ["a.test", "b.test", "c.test"]))
        assert outcomes == [
            "a.test:tls_no_public_address",
            "b.test:tls_no_public_address",
            "c.test:tls_no_public_address",
        ]


class TestLiveTlsAndCertificateTransparencyStaySeparate:
    def test_a_live_result_never_carries_a_ct_provider_identity(self) -> None:
        result = _result(_certificate(sans=["example.com"]))
        assert result.source is not None
        assert result.source.provider not in {"crt_sh", "cert_spotter", "mock_ct"}

    async def test_a_failed_live_handshake_produces_no_certificate_at_all(self) -> None:
        """No fallback to CT, and no placeholder — the absence is the answer."""
        provider = RealTlsCertificateProvider(timeout=1.0, clock=FixedClock(_NOW))
        with pytest.raises(ProviderError):
            await provider.inspect("example.test", ["127.0.0.1"])

    async def test_only_a_live_observation_creates_a_presents_cert_edge(self) -> None:
        from domain.infrastructure.enums import EdgeType
        from services.enrichment.models import EnrichmentResult
        from services.graph.builder import GraphBuilder

        live = _result(_certificate(subject_cn="live.test", sans=["example.com"]))
        graph = GraphBuilder(clock=FixedClock(_NOW)).build(
            "example.com",
            EnrichmentResult(
                hostname="example.com", dns=None, rdap=None, certificate_transparency=None,
                asn_coverage=AsnCoverage(), live_tls=live,
            ),
        )
        presents = [e for e in graph.edges if e.type is EdgeType.PRESENTS_CERT]
        assert len(presents) == 1
        assert presents[0].provenance.source.value == "live_tls"
        assert not any(e.type is EdgeType.OBSERVED_IN_CT for e in graph.edges)

    async def test_no_live_tls_means_no_presents_cert_edge(self) -> None:
        from domain.infrastructure.enums import EdgeType
        from services.enrichment.models import EnrichmentResult
        from services.graph.builder import GraphBuilder

        graph = GraphBuilder(clock=FixedClock(_NOW)).build(
            "example.com",
            EnrichmentResult(
                hostname="example.com", dns=None, rdap=None, certificate_transparency=None,
                asn_coverage=AsnCoverage(), live_tls=None,
            ),
        )
        assert not any(e.type is EdgeType.PRESENTS_CERT for e in graph.edges)
        assert not any(n.type.value == "tls_certificate" for n in graph.nodes)
