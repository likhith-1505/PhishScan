"""Certificate transparency: domain scoping, identity, and historical semantics.

The guarantee: a CT observation belongs to the domain that was queried, one
certificate is one entity however many sources saw it, and CT evidence never
becomes the certificate the target is currently serving.

Deterministic and offline. crt.sh has been unreachable throughout this work, so
its parser is exercised against its recorded response shape rather than live —
stated in `backend/README.md` rather than presented as live verification.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from domain.infrastructure.enums import EdgeType
from domain.infrastructure.models import CertificateInfo
from providers.ct.cert_spotter import RealCertSpotterCertificateTransparencyProvider
from providers.ct.crt_sh import RealCrtShCertificateTransparencyProvider
from providers.ct.interface import CertificateTransparencyResult
from providers.source import EnrichmentSource
from providers.tls.interface import TlsInspectionResult
from services.enrichment.asn_coverage import AsnCoverage
from services.enrichment.models import EnrichmentResult
from services.graph.builder import GraphBuilder
from utils.clock import FixedClock

_NOW = datetime(2026, 6, 1, tzinfo=UTC)


def _spotter_issuance(dns_names: list[str], **overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "id": "12809115180",
        "cert_sha256": "49" * 32,
        "dns_names": dns_names,
        "issuer": {"friendly_name": "Test CA", "name": "C=US, O=Test CA, CN=Test Issuing CA"},
        "not_before": "2026-05-01T00:00:00Z",
        "not_after": "2026-09-01T00:00:00Z",
        "revoked": False,
    }
    base.update(overrides)
    return base


def _crtsh_entry(name_value: str, **overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "id": 999,
        "issuer_name": "C=US, O=Test CA, CN=Test Issuing CA",
        "common_name": name_value.split("\n")[0],
        "name_value": name_value,
        "entry_timestamp": "2026-05-01T00:00:00",
        "not_before": "2026-05-01T00:00:00",
        "not_after": "2026-09-01T00:00:00",
        "serial_number": "AABBCC",
    }
    base.update(overrides)
    return base


def _spotter(body: object, status: int = 200) -> RealCertSpotterCertificateTransparencyProvider:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status, content=json.dumps(body).encode(), headers={"content-type": "application/json"}
        )

    return RealCertSpotterCertificateTransparencyProvider(
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        clock=FixedClock(_NOW),
        retry_backoff_seconds=0.0,
    )


def _crtsh(body: object, status: int = 200) -> RealCrtShCertificateTransparencyProvider:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status, content=json.dumps(body).encode(), headers={"content-type": "application/json"}
        )

    return RealCrtShCertificateTransparencyProvider(
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        clock=FixedClock(_NOW),
        retry_backoff_seconds=0.0,
    )


class TestResultsAreScopedToTheQueriedDomain:
    """Search semantics are exact-hostname — Cert Spotter is queried with
    `include_subdomains=false`, and crt.sh's `q=` is a looser identity search.
    Both responses are scoped on arrival rather than trusted: a certificate
    that does not cover this host is not this host's certificate, and letting
    its SAN list through would turn unrelated domains into "related domains"
    of the target."""

    @pytest.mark.parametrize(
        "dns_names,covers",
        [
            (["example.com"], True),
            (["example.com", "www.example.com"], True),
            (["*.example.com", "example.com"], True),
            (["www.example.com"], False),  # covers a subdomain, not the target
            (["*.example.com"], False),  # a wildcard does not cover the bare domain
            (["notexample.com"], False),
            (["example.com.evil.test"], False),
            (["evil-example.com"], False),
            (["unrelated.test"], False),
        ],
    )
    async def test_cert_spotter_keeps_only_covering_certificates(
        self, dns_names: list[str], covers: bool
    ) -> None:
        result = await _spotter([_spotter_issuance(dns_names)]).lookup("example.com")
        assert (result.certificate is not None) is covers

    @pytest.mark.parametrize(
        "name_value,covers",
        [
            ("example.com", True),
            ("example.com\nwww.example.com", True),
            ("www.example.com", False),
            ("*.example.com", False),
            ("notexample.com", False),
            ("example.com.evil.test", False),
        ],
    )
    async def test_crt_sh_keeps_only_covering_certificates(
        self, name_value: str, covers: bool
    ) -> None:
        result = await _crtsh([_crtsh_entry(name_value)]).lookup("example.com")
        assert (result.certificate is not None) is covers

    async def test_an_unrelated_certificates_sans_never_become_related_domains(self) -> None:
        """The concrete harm: a non-covering certificate contributing its own
        SAN list as this target's neighbours."""
        body = [
            _spotter_issuance(["unrelated-a.test", "unrelated-b.test"], id="1", cert_sha256="11" * 32),
            _spotter_issuance(["example.com", "legit-sibling.test"], id="2", cert_sha256="22" * 32),
        ]
        result = await _spotter(body).lookup("example.com")

        assert result.related_domains == ["legit-sibling.test"]
        assert "unrelated-a.test" not in result.san_names
        assert "unrelated-b.test" not in result.san_names

    @pytest.mark.parametrize("hostname", ["a.example.com", "foo.example.com"])
    async def test_a_wildcard_certificate_covers_a_single_label_subdomain(self, hostname: str) -> None:
        result = await _spotter([_spotter_issuance(["*.example.com"])]).lookup(hostname)
        assert result.certificate is not None

    async def test_a_wildcard_does_not_cover_a_multi_label_subdomain(self) -> None:
        """`a.b.example.com` ends with `.example.com`, so a suffix check would
        wrongly accept it. RFC 6125 wildcards match exactly one label."""
        result = await _spotter([_spotter_issuance(["*.example.com"])]).lookup("a.b.example.com")
        assert result.certificate is None


class TestCanonicalHostnameReachesBothProviders:
    @pytest.mark.parametrize("hostname", ["xn--mnchen-3ya.de", "xn--fsqu00a.xn--0zwm56d", "example.com"])
    async def test_the_query_carries_the_a_label_never_percent_encoded_utf8(
        self, hostname: str
    ) -> None:
        for build, param in (
            (RealCertSpotterCertificateTransparencyProvider, "domain"),
            (RealCrtShCertificateTransparencyProvider, "q"),
        ):
            seen: list[httpx.URL] = []

            def handler(request: httpx.Request, _seen: list[httpx.URL] = seen) -> httpx.Response:
                _seen.append(request.url)
                return httpx.Response(200, json=[], headers={"content-type": "application/json"})

            provider = build(
                http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
                clock=FixedClock(_NOW),
            )
            await provider.lookup(hostname)
            assert seen[0].params[param] == hostname
            assert "%" not in seen[0].params[param]
            assert seen[0].params[param].isascii()


class TestCertificateIdentity:
    """One certificate is one entity, however many sources observed it."""

    @staticmethod
    def _graph(ct: CertificateTransparencyResult, live: TlsInspectionResult | None):  # noqa: ANN205
        return GraphBuilder(clock=FixedClock(_NOW)).build(
            "example.com",
            EnrichmentResult(
                hostname="example.com", dns=None, rdap=None, certificate_transparency=ct,
                asn_coverage=AsnCoverage(), live_tls=live,
            ),
        )

    @staticmethod
    def _certificate(issuer: str = "Test CA", serial: str = "01") -> CertificateInfo:
        return CertificateInfo(
            issuer=issuer, subject="example.com",
            valid_from=_NOW - timedelta(days=30), valid_to=_NOW + timedelta(days=60),
            serial_number=serial, is_self_signed=False, days_until_expiry=60,
        )

    def test_one_certificate_seen_live_and_in_ct_is_one_node(self) -> None:
        """It was two: the live branch keyed on the DER digest while the CT
        branch keyed on the provider's own log-entry id. wikipedia.org showed
        it with identical fingerprints and node ids `ctid-16313322805` and
        `ctid-08e0b65d…`."""
        digest = "ab" * 32
        ct = CertificateTransparencyResult(
            hostname="example.com", certificate=self._certificate(), san_names=["example.com"],
            certificate_id="16313322805", fingerprint_sha256=digest, providers=["cert_spotter"],
            source=EnrichmentSource(provider="cert_spotter", retrieved_at=_NOW),
        )
        live = TlsInspectionResult(
            hostname="example.com", certificate=self._certificate(), san_names=["example.com"],
            fingerprint_sha256=digest, matches_hostname=True,
            source=EnrichmentSource(provider="live_tls", retrieved_at=_NOW),
        )
        graph = self._graph(ct, live)

        certificates = [n for n in graph.nodes if n.type.value == "tls_certificate"]
        assert len(certificates) == 1

    def test_genuinely_different_certificates_stay_distinct(self) -> None:
        ct = CertificateTransparencyResult(
            hostname="example.com", certificate=self._certificate(issuer="Old CA", serial="01"),
            san_names=["example.com"], fingerprint_sha256="11" * 32, providers=["cert_spotter"],
            source=EnrichmentSource(provider="cert_spotter", retrieved_at=_NOW),
        )
        live = TlsInspectionResult(
            hostname="example.com", certificate=self._certificate(issuer="New CA", serial="02"),
            san_names=["example.com"], fingerprint_sha256="22" * 32, matches_hostname=True,
            source=EnrichmentSource(provider="live_tls", retrieved_at=_NOW),
        )
        graph = self._graph(ct, live)
        assert len([n for n in graph.nodes if n.type.value == "tls_certificate"]) == 2

    async def test_one_certificate_under_several_issuance_ids_collapses(self) -> None:
        body = [
            _spotter_issuance(["example.com"], id="1"),
            _spotter_issuance(["example.com"], id="2"),
            _spotter_issuance(["example.com"], id="3"),
        ]
        result = await _spotter(body).lookup("example.com")
        assert result.san_names == ["example.com"]
        assert result.fingerprint_sha256 == "49" * 32


class TestHistoricalSemantics:
    @staticmethod
    def _ct(digest: str, issuer: str) -> CertificateTransparencyResult:
        return CertificateTransparencyResult(
            hostname="example.com",
            certificate=CertificateInfo(
                issuer=issuer, subject="example.com",
                valid_from=_NOW - timedelta(days=200), valid_to=_NOW - timedelta(days=100),
                serial_number="01", is_self_signed=False, days_until_expiry=-100,
            ),
            san_names=["example.com"], fingerprint_sha256=digest, providers=["cert_spotter"],
            source=EnrichmentSource(provider="cert_spotter", retrieved_at=_NOW),
        )

    @staticmethod
    def _live(digest: str, issuer: str) -> TlsInspectionResult:
        return TlsInspectionResult(
            hostname="example.com",
            certificate=CertificateInfo(
                issuer=issuer, subject="example.com",
                valid_from=_NOW - timedelta(days=10), valid_to=_NOW + timedelta(days=80),
                serial_number="02", is_self_signed=False, days_until_expiry=80,
            ),
            san_names=["example.com"], fingerprint_sha256=digest, matches_hostname=True,
            source=EnrichmentSource(provider="live_tls", retrieved_at=_NOW),
        )

    def test_a_ct_certificate_never_becomes_the_presented_certificate(self) -> None:
        graph = GraphBuilder(clock=FixedClock(_NOW)).build(
            "example.com",
            EnrichmentResult(
                hostname="example.com", dns=None, rdap=None, asn_coverage=AsnCoverage(),
                certificate_transparency=self._ct("11" * 32, "Old CA"),
                live_tls=self._live("22" * 32, "Current CA"),
            ),
        )
        presents = next(e for e in graph.edges if e.type is EdgeType.PRESENTS_CERT)
        logged = next(e for e in graph.edges if e.type is EdgeType.OBSERVED_IN_CT)

        assert presents.target != logged.target
        assert presents.provenance.source.value == "live_tls"
        assert logged.provenance.source.value == "certificate_transparency"
        assert next(n for n in graph.nodes if n.id == presents.target).label == "Current CA"
        assert next(n for n in graph.nodes if n.id == logged.target).label == "Old CA"

    def test_ct_alone_creates_no_presented_certificate(self) -> None:
        graph = GraphBuilder(clock=FixedClock(_NOW)).build(
            "example.com",
            EnrichmentResult(
                hostname="example.com", dns=None, rdap=None, asn_coverage=AsnCoverage(),
                certificate_transparency=self._ct("11" * 32, "Logged CA"), live_tls=None,
            ),
        )
        assert not any(e.type is EdgeType.PRESENTS_CERT for e in graph.edges)
        assert any(e.type is EdgeType.OBSERVED_IN_CT for e in graph.edges)

    def test_ct_evidence_is_marked_historical_never_observed(self) -> None:
        graph = GraphBuilder(clock=FixedClock(_NOW)).build(
            "example.com",
            EnrichmentResult(
                hostname="example.com", dns=None, rdap=None, asn_coverage=AsnCoverage(),
                certificate_transparency=self._ct("11" * 32, "Logged CA"), live_tls=None,
            ),
        )
        node = next(n for n in graph.nodes if n.type.value == "tls_certificate")
        assert node.provenance.status.value == "historical"

    def test_ct_fabricates_no_other_infrastructure(self) -> None:
        """A certificate is not an IP, an ASN, a registrar or a nameserver."""
        graph = GraphBuilder(clock=FixedClock(_NOW)).build(
            "example.com",
            EnrichmentResult(
                hostname="example.com", dns=None, rdap=None, asn_coverage=AsnCoverage(),
                certificate_transparency=self._ct("11" * 32, "Logged CA"), live_tls=None,
            ),
        )
        assert {n.type.value for n in graph.nodes} <= {"domain", "tls_certificate"}


class TestTemporalSafety:
    """CT observations will feed the temporal GraphSAGE dataset, which filters
    on `first_seen`. An observation time this service did not establish must
    never place evidence before the moment it was actually collected."""

    @staticmethod
    def _with_observed_at(observed_at: datetime | None) -> CertificateTransparencyResult:
        return CertificateTransparencyResult(
            hostname="example.com",
            certificate=CertificateInfo(
                issuer="CA", subject="example.com",
                valid_from=_NOW - timedelta(days=30), valid_to=_NOW + timedelta(days=60),
                serial_number="01", is_self_signed=False, days_until_expiry=60,
            ),
            san_names=["example.com"], observed_at=observed_at, fingerprint_sha256="11" * 32,
            providers=["cert_spotter"],
            source=EnrichmentSource(provider="cert_spotter", retrieved_at=_NOW),
        )

    @pytest.mark.parametrize(
        "observed_at",
        [
            _NOW + timedelta(days=1),
            datetime(2030, 1, 1, tzinfo=UTC),
            _NOW,
            None,
        ],
        ids=["just-future", "far-future", "equal-to-collection", "absent"],
    )
    def test_an_unusable_observation_time_falls_back_to_the_collection_instant(
        self, observed_at: datetime | None
    ) -> None:
        graph = GraphBuilder(clock=FixedClock(_NOW)).build(
            "example.com",
            EnrichmentResult(
                hostname="example.com", dns=None, rdap=None, asn_coverage=AsnCoverage(),
                certificate_transparency=self._with_observed_at(observed_at), live_tls=None,
            ),
        )
        node = next(n for n in graph.nodes if n.type.value == "tls_certificate")
        assert node.first_seen == _NOW
        assert node.last_seen is None

    def test_a_genuine_earlier_observation_is_preserved(self) -> None:
        earlier = _NOW - timedelta(days=45)
        graph = GraphBuilder(clock=FixedClock(_NOW)).build(
            "example.com",
            EnrichmentResult(
                hostname="example.com", dns=None, rdap=None, asn_coverage=AsnCoverage(),
                certificate_transparency=self._with_observed_at(earlier), live_tls=None,
            ),
        )
        node = next(n for n in graph.nodes if n.type.value == "tls_certificate")
        assert node.first_seen == earlier
        assert node.last_seen == _NOW

    @pytest.mark.parametrize("observed_at", [_NOW + timedelta(days=1), datetime(2030, 1, 1, tzinfo=UTC)])
    def test_no_certificate_node_is_ever_dated_after_collection(
        self, observed_at: datetime
    ) -> None:
        graph = GraphBuilder(clock=FixedClock(_NOW)).build(
            "example.com",
            EnrichmentResult(
                hostname="example.com", dns=None, rdap=None, asn_coverage=AsnCoverage(),
                certificate_transparency=self._with_observed_at(observed_at), live_tls=None,
            ),
        )
        for node in graph.nodes:
            if node.first_seen is not None:
                assert node.first_seen <= _NOW
            if node.first_seen is not None and node.last_seen is not None:
                assert node.first_seen <= node.last_seen

    async def test_cert_spotter_invents_no_observation_time(self) -> None:
        """Its issuances endpoint reports no CT log entry timestamp. Filling
        one in would place evidence at a moment nothing reported."""
        result = await _spotter([_spotter_issuance(["example.com"])]).lookup("example.com")
        assert result.observed_at is None


class TestIsolationBetweenInvestigations:
    async def test_concurrent_lookups_keep_each_domains_certificate(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            domain = request.url.params["domain"]
            body = [
                _spotter_issuance(
                    [domain], id=f"id-{domain}", cert_sha256=f"{abs(hash(domain)):064x}"[:64]
                )
            ]
            return httpx.Response(
                200, content=json.dumps(body).encode(), headers={"content-type": "application/json"}
            )

        provider = RealCertSpotterCertificateTransparencyProvider(
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
            clock=FixedClock(_NOW),
        )
        hostnames = ["a.test", "b.test", "c.test", "a.test"]
        results = await asyncio.gather(*(provider.lookup(h) for h in hostnames))

        for hostname, result in zip(hostnames, results, strict=True):
            assert result.hostname == hostname
            assert result.san_names == [hostname]

    def test_neither_provider_module_holds_mutable_state(self) -> None:
        import providers.ct.cert_spotter as spotter
        import providers.ct.crt_sh as crtsh

        for module in (spotter, crtsh):
            mutable = [
                name
                for name, value in vars(module).items()
                if not name.startswith("_") and isinstance(value, list | dict | set)
            ]
            assert mutable == [], f"{module.__name__} holds {mutable}"
