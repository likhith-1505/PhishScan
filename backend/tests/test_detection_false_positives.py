"""Regression tests for the detection-layer false positives found in audit.

Every case here was reproduced against live enrichment before being fixed,
and every one is expressed as a *property* rather than a domain allow-list —
whitelisting wikipedia.org would hide the bug rather than fix it. The
properties are:

- a certificate covering many domains must not, on its own, raise risk
- a hostname inside a brand's own domain is not impersonating that brand
- a fabricated value must never contribute to a score

Measured before the fix, against real providers:

    host              SANs  suspicious-nodes  graph  verdict
    github.com           2                 0   11.0  legitimate
    wikipedia.org       41                14  100.0  suspicious
    google.com          65                15  100.0  suspicious
    amazon.com          47                40  100.0  suspicious
    microsoft.com      163               162  100.0  suspicious

github.com escaped only because its certificate happens to carry two names.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from domain.infrastructure.enums import NodeType
from domain.infrastructure.models import (
    CertificateInfo,
    DnsRecord,
    InfrastructureGraph,
    InfrastructureNode,
)
from domain.infrastructure.provenance import EvidenceProvenance, EvidenceSource
from domain.investigation.enums import Classification, SignalSeverity
from providers.dns.interface import DnsLookupResult
from providers.source import EnrichmentSource
from providers.tls.interface import TlsInspectionResult
from services.detection.fusion import WeightedFusion
from services.detection.graph import StructuralGraphDetector
from services.detection.semantic import LexicalSemanticDetector
from services.enrichment.asn_coverage import AsnCoverage
from services.enrichment.models import EnrichmentResult
from services.graph.builder import GraphBuilder, subject_node_id
from services.graph.context import GraphContextCalculator
from services.investigation.url_normalization import normalize_url
from tests.fixtures.simulated.profile import build_domain_profile, matched_brand_for
from utils.clock import FixedClock

_NOW = datetime(2026, 6, 1, tzinfo=UTC)


def _enrichment_with_sans(hostname: str, san_count: int) -> EnrichmentResult:
    """A domain serving one certificate that also covers `san_count` others —
    the shape of every large organisation's certificate."""
    sans = [hostname, *(f"service-{i}.{hostname}" for i in range(san_count))]
    return EnrichmentResult(
        hostname=hostname,
        dns=DnsLookupResult(
            hostname=hostname,
            records=[DnsRecord(type="A", value="203.0.113.10", ttl=300)],
            source=EnrichmentSource(provider="dns_resolver", retrieved_at=_NOW),
        ),
        rdap=None,
        certificate_transparency=None,
        asn_coverage=AsnCoverage(),
        live_tls=TlsInspectionResult(
            hostname=hostname,
            certificate=CertificateInfo(
                issuer="Public CA",
                subject=hostname,
                valid_from=_NOW - timedelta(days=30),
                valid_to=_NOW + timedelta(days=60),
                serial_number="01",
                is_self_signed=False,
                days_until_expiry=60,
            ),
            san_names=sans,
            source=EnrichmentSource(provider="live_tls", retrieved_at=_NOW),
        ),
    )


async def _score(hostname: str, san_count: int) -> tuple[float, float, Classification]:
    enrichment = _enrichment_with_sans(hostname, san_count)
    graph = GraphBuilder(clock=FixedClock(_NOW)).build(hostname, enrichment)
    context = GraphContextCalculator().calculate(graph, subject_node_id(hostname))
    semantic = await LexicalSemanticDetector().predict(normalize_url(f"https://{hostname}"))
    graph_signal = await StructuralGraphDetector().predict(hostname, graph, context)
    fusion = await WeightedFusion().predict(semantic, graph_signal, context)
    return graph_signal.score, fusion.risk_score, fusion.classification


class TestCertificateBreadthIsNotRisk:
    @pytest.mark.parametrize("san_count", [0, 2, 14, 40, 65, 162])
    async def test_graph_score_does_not_grow_with_san_count(self, san_count: int) -> None:
        graph_score, _, _ = await _score("legitimate-org.example", san_count)
        assert graph_score < 35, f"{san_count} SANs drove the graph score to {graph_score}"

    async def test_a_broad_certificate_alone_never_reaches_a_suspicious_verdict(self) -> None:
        """The exact wikipedia.org failure, as a property."""
        _, risk, classification = await _score("legitimate-org.example", 41)
        assert classification is Classification.LEGITIMATE, f"risk={risk}"

    async def test_two_and_one_hundred_sans_score_within_a_few_points(self) -> None:
        """Certificate breadth is an organisational fact, not a risk gradient."""
        narrow, _, _ = await _score("legitimate-org.example", 2)
        broad, _, _ = await _score("legitimate-org.example", 100)
        assert abs(broad - narrow) < 10

    async def test_san_siblings_carry_no_severity(self) -> None:
        graph = GraphBuilder(clock=FixedClock(_NOW)).build(
            "legitimate-org.example", _enrichment_with_sans("legitimate-org.example", 12)
        )
        siblings = [n for n in graph.nodes if not n.is_subject and n.type.value == "domain"]
        assert siblings, "no siblings were built at all"
        assert all(n.severity is None for n in siblings)


class TestBrandMatchingIsRegistrableAware:
    @pytest.mark.parametrize(
        "hostname",
        [
            "google.com",
            "www.google.com",
            "docs.google.com",
            "aws.amazon.com",
            "support.microsoft.com",
            "photos.apple.com",
        ],
    )
    def test_a_brands_own_hostnames_are_not_impersonations_of_it(self, hostname: str) -> None:
        assert matched_brand_for(hostname) is None
        assert build_domain_profile(hostname).base_score < 35

    @pytest.mark.parametrize(
        "hostname",
        [
            "google-login.xyz",
            "paypal-verify.top",
            "google.com.evil.test",
            "secure-apple-id.click",
        ],
    )
    def test_a_hostname_outside_the_brands_domain_still_matches(self, hostname: str) -> None:
        assert matched_brand_for(hostname) is not None

    def test_no_domain_receives_a_scoring_exemption(self) -> None:
        """`KNOWN_BRANDS` used to zero the score for six specific domains. A
        hardcoded "known good" list is not a detection rule, and it produced
        the contradiction that google.com was exempt while docs.google.com was
        flagged as impersonating it."""
        import tests.fixtures.simulated.profile as profile_module

        assert not hasattr(profile_module, "KNOWN_BRANDS")

        # The score must be exactly the documented formula for every hostname,
        # with no per-domain branch. Previously a whitelisted domain took
        # `seed % 6` where everything else took `seed % 18`.
        for hostname in ("google.com", "github.com", "wikipedia.org", "some-other-domain.example"):
            p = build_domain_profile(hostname)
            expected = float(p.seed % 18)
            if p.has_brand_lookalike:
                expected += 45
            if p.has_suspicious_keyword:
                expected += 20
            if p.uses_free_tld:
                expected += 15
            assert p.base_score == max(2.0, min(98.0, expected)), hostname


class TestNoFabricatedValueInfluencesAScore:
    def test_hashed_domain_age_does_not_contribute_to_the_semantic_score(self) -> None:
        """`domain_age_days` is derived from a hash of the hostname and can
        contradict reality by years — cloudflare.com hashes to 3 days against
        a real registration age of 6394. `LexicalSemanticDetector` reads this
        score in real mode, so a fabricated age was steering real verdicts."""
        young = next(
            build_domain_profile(f"host-{i}.example")
            for i in range(500)
            if build_domain_profile(f"host-{i}.example").domain_age_days < 30
        )
        old = next(
            build_domain_profile(f"host-{i}.example")
            for i in range(500)
            if build_domain_profile(f"host-{i}.example").domain_age_days >= 30
        )
        # Both are unremarkable by every *scored* property, so the fabricated
        # age must not separate them by the 15 points it used to add.
        for p in (young, old):
            assert not p.has_brand_lookalike and not p.has_suspicious_keyword and not p.uses_free_tld
        assert abs(young.base_score - old.base_score) < 15


class TestOneObservationIsScoredOnce:
    """A single self-signed certificate used to score twice.

    `GraphBuilder` assigns a severity to exactly one kind of node — a TLS
    certificate node, `HIGH_RISK` when the certificate is self-signed (SAN
    siblings deliberately carry none; see `test_san_siblings_carry_no_severity`
    above). `StructuralGraphDetector` counted every severity-bearing non-subject
    node as a "suspicious neighbour" *and* separately detected the self-signed
    certificate, so one observation contributed under both terms: 12 + 20 = 32.

    The same certificate observed both live and in a CT log is two nodes, so it
    reached 24 + 20 = 44 — a second provider seeing the same certificate raised
    the domain's risk, which is a property of our collection, not of the domain.
    """

    @staticmethod
    def _graph(*certificate_severities: SignalSeverity, flagged_domains: int = 0) -> InfrastructureGraph:
        provenance = EvidenceProvenance.from_source(
            EvidenceSource.LIVE_TLS, EnrichmentSource(provider="live_tls", retrieved_at=_NOW)
        )
        nodes = [
            InfrastructureNode(
                id="domain:subject.test",
                type=NodeType.DOMAIN,
                label="subject.test",
                is_subject=True,
                provenance=provenance,
            )
        ]
        nodes += [
            InfrastructureNode(
                id=f"certificate:c{i}",
                type=NodeType.TLS_CERTIFICATE,
                label=f"CA {i}",
                severity=severity,
                provenance=provenance,
            )
            for i, severity in enumerate(certificate_severities)
        ]
        nodes += [
            InfrastructureNode(
                id=f"domain:flagged{i}.test",
                type=NodeType.DOMAIN,
                label=f"flagged{i}.test",
                severity=SignalSeverity.SUSPICIOUS,
                provenance=provenance,
            )
            for i in range(flagged_domains)
        ]
        return InfrastructureGraph(nodes=nodes, edges=[])

    async def _score(self, graph: InfrastructureGraph) -> tuple[float, dict[str, str]]:
        context = GraphContextCalculator().calculate(graph, "domain:subject.test")
        signal = await StructuralGraphDetector().predict("subject.test", graph, context)
        return signal.score, {f.name: f.value for f in signal.features}

    async def test_a_self_signed_certificate_is_not_counted_as_its_own_neighbour(self) -> None:
        score, features = await self._score(self._graph(SignalSeverity.HIGH_RISK))
        assert features["self_signed_certificate"] == "true"
        assert features["suspicious_neighbours"] == "0", "the certificate is not a neighbouring domain"
        assert score == 20.0, "the self-signed signal must carry its own weight exactly once"

    async def test_the_same_certificate_seen_twice_does_not_raise_risk(self) -> None:
        """Live TLS and CT observing one certificate is two nodes. How many
        providers saw it is a fact about us, never about the domain."""
        once, _ = await self._score(self._graph(SignalSeverity.HIGH_RISK))
        twice, features = await self._score(
            self._graph(SignalSeverity.HIGH_RISK, SignalSeverity.HIGH_RISK)
        )
        assert twice == once
        assert features["suspicious_neighbours"] == "0"

    async def test_a_genuinely_flagged_neighbour_domain_still_counts(self) -> None:
        """The fix must not disable the neighbour term itself."""
        score, features = await self._score(
            self._graph(SignalSeverity.HIGH_RISK, flagged_domains=1)
        )
        assert features["suspicious_neighbours"] == "1"
        assert score == 32.0  # 20 self-signed + 12 for the one flagged neighbour

    async def test_a_normal_certificate_contributes_nothing(self) -> None:
        score, features = await self._score(self._graph(SignalSeverity.INFO))
        assert features["self_signed_certificate"] == "false"
        assert features["suspicious_neighbours"] == "0"
        assert score == 0.0


class TestSemanticSignalStillSeparatesPhishingFromLegitimate:
    """The fixes must not have removed genuine detection ability."""

    @pytest.mark.parametrize(
        "phishing,legitimate",
        [
            ("secure-paypal-verify-account.xyz", "wikipedia.org"),
            ("apple-id-confirm.top", "github.com"),
            ("login-microsoft-update.click", "cloudflare.com"),
        ],
    )
    def test_phishing_flavoured_hostnames_score_far_higher(self, phishing: str, legitimate: str) -> None:
        assert build_domain_profile(phishing).base_score - build_domain_profile(legitimate).base_score > 40
