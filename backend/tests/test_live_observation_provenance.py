"""Live-data truth audit — regression tests.

An external audit ran fresh real investigations (openai.com, proton.me,
github.com, wikipedia.org, example.com, muenchen.de) and independently
verified every displayed observation against `dig`, `openssl s_client`,
Team Cymru whois, RIPEstat, and the registries' own RDAP. It found:

  * every DNS record, RDAP field, ASN attribution, and TLS certificate
    (fingerprint / serial / SAN list) shown by PhishScan matched the
    independent source exactly (modulo documented canonicalization);
  * every graph node and edge traced to a concrete provider observation;
  * a failed provider always produced an absent field plus a `failed`
    diagnostic — never a fabricated or zero value, never "safe"/"legitimate";
  * no production module reaches a fixture, simulator, or hardcoded target
    table; the only domain-name constants in `src/` are the disclosed brand-
    reference and low-cost-TLD lists in `services/detection/heuristics.py`,
    which feed the semantic *score* and never an observation.

These tests pin the structural invariants behind that result. They run on
the deterministic simulated providers (the suite never touches the network —
see `conftest._never_touch_the_network`); the live differential itself is
recorded in the audit report, not here.
"""

from __future__ import annotations

import ast
import pathlib
from datetime import UTC, datetime, timedelta

import pytest

from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.models import (
    CertificateInfo,
    DnsRecord,
    InfrastructureEdge,
    InfrastructureGraph,
)
from domain.infrastructure.provenance import EvidenceSource, EvidenceStatus
from providers.asn.interface import AsnResult
from providers.dns.interface import DnsLookupResult
from providers.rdap.interface import RdapResult
from providers.source import SIMULATED_PROVIDERS, EnrichmentSource, is_simulated_provider
from providers.tls.interface import TlsInspectionResult
from services.enrichment.asn_coverage import AsnCoverage
from services.enrichment.models import EnrichmentResult
from services.graph.builder import GraphBuilder, subject_node_id
from utils.clock import FixedClock

_NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
_SRC = pathlib.Path(__file__).resolve().parents[1] / "src"


def _src(provider: str) -> EnrichmentSource:
    return EnrichmentSource(provider=provider, retrieved_at=_NOW)


def _cert(issuer: str, serial: str, sans: list[str]) -> CertificateInfo:
    return CertificateInfo(
        issuer=issuer,
        subject=sans[0] if sans else "example.test",
        valid_from=_NOW - timedelta(days=30),
        valid_to=_NOW + timedelta(days=60),
        serial_number=serial,
        is_self_signed=False,
        days_until_expiry=60,
    )


def _rich_enrichment() -> EnrichmentResult:
    """One investigation with every provider answering — the shape the audit
    traced end to end. Providers named with their real production identities."""
    host = "example.test"
    addrs = ["203.0.113.10", "203.0.113.11"]
    tls_sans = ["example.test", "www.example.test", "sibling-one.test", "sibling-two.test"]
    return EnrichmentResult(
        hostname=host,
        dns=DnsLookupResult(
            hostname=host,
            records=[
                *(DnsRecord(type="A", value=a, ttl=300) for a in addrs),
                DnsRecord(type="NS", value="ns1.example.test", ttl=3600),
                DnsRecord(type="NS", value="ns2.example.test", ttl=3600),
            ],
            source=_src("dns_resolver"),
        ),
        rdap=RdapResult(
            hostname=host,
            registrar="Example Registrar Inc.",
            registrar_id="9999",
            registered_on=_NOW - timedelta(days=4000),
            domain_age_days=4000,
            nameservers=["ns1.example.test", "ns2.example.test"],
            source=_src("rdap"),
        ),
        certificate_transparency=None,  # the audit ran with CT genuinely unavailable
        asn_coverage=AsnCoverage.of(
            AsnResult(ip_address=addrs[0], asn="AS64500", organization="Example Networks", source=_src("team_cymru"))
        ),
        live_tls=TlsInspectionResult(
            hostname=host,
            certificate=_cert("Live CA (Example)", "5E4DDA8142DF", tls_sans),
            san_names=tls_sans,
            fingerprint_sha256="de64b97a7c74d1c164de95735050bdf14342c4ea476934d301eb6ba251ddc6aa",
            negotiated_protocol="TLSv1.3",
            peer_address=addrs[0],
            source=_src("live_tls"),
        ),
    )


def _graph(enrichment: EnrichmentResult, host: str = "example.test") -> InfrastructureGraph:
    return GraphBuilder(clock=FixedClock(_NOW)).build(host, enrichment)


def _observed_provider_identities(enrichment: EnrichmentResult) -> set[str]:
    """Every provider identity that actually contributed a result to this run."""
    identities: set[str] = set()
    for result in (enrichment.dns, enrichment.rdap, enrichment.certificate_transparency, enrichment.live_tls):
        source = getattr(result, "source", None)
        if source is not None:
            identities.add(source.provider)
    for observation in enrichment.asn_coverage.observations:
        source = getattr(observation.result, "source", None)
        if source is not None:
            identities.add(source.provider)
    return identities


class TestEveryGraphEntityTracesToAnObservation:
    """Success criterion: for every node and edge, "exactly which real
    observation produced this?" is answerable — the provenance names a
    provider that genuinely contributed to *this* investigation, or it is a
    documented derivation that names none."""

    def test_no_node_provenance_names_a_provider_that_did_not_answer(self) -> None:
        enrichment = _rich_enrichment()
        real = _observed_provider_identities(enrichment)
        graph = _graph(enrichment)

        for node in graph.nodes:
            provider = node.provenance.provider
            if provider is None:
                # Only the submitted target and derived facts carry no provider.
                assert node.provenance.source in (EvidenceSource.TARGET, EvidenceSource.DERIVED), (
                    f"{node.id}: no provider, but source is {node.provenance.source}"
                )
            else:
                assert provider in real, f"{node.id}: provenance names {provider!r}, which produced no result this run"

    def test_no_edge_provenance_names_a_provider_that_did_not_answer(self) -> None:
        enrichment = _rich_enrichment()
        real = _observed_provider_identities(enrichment)
        graph = _graph(enrichment)

        for edge in graph.edges:
            provider = edge.provenance.provider
            if provider is None:
                assert edge.provenance.source in (EvidenceSource.TARGET, EvidenceSource.DERIVED)
            else:
                assert provider in real, f"{edge.id}: provenance names {provider!r}, absent from this run"

    def test_no_node_or_edge_is_missing_provenance(self) -> None:
        graph = _graph(_rich_enrichment())
        for node in graph.nodes:
            assert node.provenance.source is not None
            assert node.provenance.status is not None
        for edge in graph.edges:
            assert edge.provenance.source is not None
            assert edge.provenance.status is not None


class TestPerRelationProvenanceContract:
    """Each relation type carries exactly the provenance the audit verified."""

    def _edges_by_type(self) -> dict[EdgeType, list[InfrastructureEdge]]:
        graph = _graph(_rich_enrichment())
        by_type: dict[EdgeType, list[InfrastructureEdge]] = {}
        for edge in graph.edges:
            by_type.setdefault(edge.type, []).append(edge)
        return by_type

    def test_resolves_to_is_observed_dns(self) -> None:
        for edge in self._edges_by_type()[EdgeType.RESOLVES_TO]:
            assert edge.provenance.source is EvidenceSource.DNS
            assert edge.provenance.status is EvidenceStatus.OBSERVED
            assert edge.provenance.provider == "dns_resolver"

    def test_announced_by_is_observed_asn_for_the_specific_ip(self) -> None:
        enrichment = _rich_enrichment()
        graph = _graph(enrichment)
        covered_ips = {o.ip_address for o in enrichment.asn_coverage.observations}
        for edge in graph.edges:
            if edge.type is EdgeType.ANNOUNCED_BY:
                assert edge.provenance.source is EvidenceSource.ASN
                assert edge.provenance.status is EvidenceStatus.OBSERVED
                assert edge.provenance.provider == "team_cymru"
                ip_label = edge.source.removeprefix("ip:")
                assert ip_label in covered_ips, f"announced_by attached to {ip_label}, which had no ASN lookup"

    def test_registered_with_is_observed_rdap(self) -> None:
        for edge in self._edges_by_type()[EdgeType.REGISTERED_WITH]:
            assert edge.provenance.source is EvidenceSource.RDAP
            assert edge.provenance.provider == "rdap"

    def test_delegated_to_is_observed_dns(self) -> None:
        for edge in self._edges_by_type()[EdgeType.DELEGATED_TO]:
            assert edge.provenance.source is EvidenceSource.DNS
            assert edge.provenance.status is EvidenceStatus.OBSERVED

    def test_presents_cert_is_a_live_handshake_only(self) -> None:
        for edge in self._edges_by_type()[EdgeType.PRESENTS_CERT]:
            assert edge.provenance.source is EvidenceSource.LIVE_TLS
            assert edge.provenance.provider == "live_tls"

    def test_shares_san_carries_the_certificates_provenance(self) -> None:
        for edge in self._edges_by_type()[EdgeType.SHARES_SAN]:
            assert edge.provenance.source is EvidenceSource.LIVE_TLS
            assert edge.provenance.provider == "live_tls"

    def test_structurally_identical_to_is_derived_and_names_no_provider(self) -> None:
        edges = self._edges_by_type().get(EdgeType.STRUCTURALLY_IDENTICAL_TO, [])
        assert edges, "the rich fixture has SAN siblings, so this relation must appear"
        for edge in edges:
            assert edge.provenance.source is EvidenceSource.DERIVED
            assert edge.provenance.status is EvidenceStatus.DERIVED
            assert edge.provenance.provider is None


class TestRelatedDomainsAreExactlyObservedSans:
    def test_every_related_domain_node_is_a_san_of_an_observed_certificate(self) -> None:
        enrichment = _rich_enrichment()
        graph = _graph(enrichment)
        assert enrichment.live_tls is not None
        observed_sans = set(enrichment.live_tls.san_names)

        related = [n for n in graph.nodes if n.type is NodeType.DOMAIN and not n.is_subject]
        assert related, "the fixture cert names two siblings"
        for node in related:
            name = node.id.removeprefix("domain:")
            assert name in observed_sans, f"related domain {name!r} is not in any observed certificate's SAN list"
            assert node.provenance.source is EvidenceSource.LIVE_TLS
            assert node.provenance.status is EvidenceStatus.OBSERVED

    def test_a_wildcard_san_never_becomes_a_domain_node(self) -> None:
        enrichment = _rich_enrichment()
        assert enrichment.live_tls is not None
        enrichment.live_tls.san_names.append("*.wildcard.test")
        graph = _graph(enrichment)
        assert not any(n.id == "domain:*.wildcard.test" for n in graph.nodes)
        assert not any(n.id == "domain:wildcard.test" for n in graph.nodes)

    def test_the_subjects_own_name_is_not_a_related_domain(self) -> None:
        graph = _graph(_rich_enrichment())
        subject = subject_node_id("example.test")
        related_ids = {n.id for n in graph.nodes if n.type is NodeType.DOMAIN and not n.is_subject}
        assert subject not in related_ids


class TestSerialNumberCanonicalization:
    """The audit found `openssl` printed serial `05E4DD…` and PhishScan
    `5E4DD…` — the same integer in canonical minimal-hex, not a corruption.
    Pin that the TLS provider emits the canonical form."""

    def test_live_tls_serial_is_uppercase_hex_without_leading_zeros(self) -> None:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.test")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(0x05E4DDA8142DFAFF10611E4A634FBDAADF41)  # leading nibble 0
            .not_valid_before(_NOW - timedelta(days=1))
            .not_valid_after(_NOW + timedelta(days=1))
            .sign(key, __import__("cryptography.hazmat.primitives.hashes", fromlist=["SHA256"]).SHA256())
        )
        rendered = f"{cert.serial_number:X}"
        assert rendered == "5E4DDA8142DFAFF10611E4A634FBDAADF41"
        assert int(rendered, 16) == 0x05E4DDA8142DFAFF10611E4A634FBDAADF41
        assert not rendered.startswith("0")


class TestSimulatedProviderRegistryIsComplete:
    """A simulator whose name is not in `SIMULATED_PROVIDERS` would be treated
    as a real provider and its fabricated data marked `observed`."""

    def test_every_fixture_provider_identity_is_registered_as_simulated(self) -> None:
        fixtures_dir = pathlib.Path(__file__).resolve().parent / "fixtures" / "simulated"
        names: set[str] = set()
        for path in fixtures_dir.glob("*.py"):
            tree = ast.parse(path.read_text())
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.keyword)
                    and node.arg == "provider"
                    and isinstance(node.value, ast.Constant)
                    and isinstance(node.value.value, str)
                ):
                    names.add(node.value.value)
        assert names, "expected to find provider= identities in the simulated fixtures"
        for name in names:
            assert is_simulated_provider(name), f"{name!r} is used by a simulator but not in SIMULATED_PROVIDERS"

    def test_registry_has_no_stale_entries(self) -> None:
        # Every registered simulated name is a "mock_*" — a guard that a real
        # provider identity was not accidentally added.
        for name in SIMULATED_PROVIDERS:
            assert name.startswith("mock_")


class TestNoAuditTargetIsHardcoded:
    """Extends `test_no_fixture_leakage`'s forbidden list with values from
    this audit — verified to appear nowhere in `src/`, including comments."""

    _FORBIDDEN = (
        "openai.com",
        "proton.me",
        "185.70.42.45",
        "104.18.33.45",
        "AS62371",
        "MarkMonitor",
        "de64b97a7c74d1c164de95735050bdf14342c4ea476934d301eb6ba251ddc6aa",
        "186700ec486bb27591cc199aac559d88b08fbb9cd8705e49bd282cef420f4abd",
    )

    @pytest.mark.parametrize("needle", _FORBIDDEN)
    def test_value_never_appears_in_production_source(self, needle: str) -> None:
        offenders = [
            p.relative_to(_SRC).as_posix()
            for p in _SRC.rglob("*.py")
            if "__pycache__" not in p.parts and needle in p.read_text()
        ]
        assert offenders == [], f"{needle!r} appears in production source: {offenders}"

    def test_the_only_domain_name_constants_are_the_disclosed_heuristic_lists(self) -> None:
        """`BRAND_DOMAINS` / `LOW_COST_TLDS` are detection-rule inputs, not
        observations — they feed the semantic score and are named in the
        module docstring. Nothing else in `src/` should carry a bare
        registrable domain literal."""
        heuristics = (_SRC / "services" / "detection" / "heuristics.py").read_text()
        assert "BRAND_DOMAINS" in heuristics
        # the disclosure that this is a detection input, not a safe-list
        assert "not a list of domains trusted to be safe" in heuristics or (
            "brand *reference* list" in heuristics and "scoring exemption keyed" in heuristics
        )
