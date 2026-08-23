"""One coherent, target-aware fixture per domain — the single source of truth
for every mock provider.

MOCK DATA ONLY. Nothing here is observed; all of it is invented. What makes
it useful, and what the previous generation of mocks got wrong, is
*coherence*: each provider used to derive its own answer from a hash of the
hostname independently, so a single investigation could report an IP from
one hash bucket, a registrar from another, and a certificate issuer from a
third. The result was internally contradictory — `google.com` resolving to a
random address, delegated to Cloudflare, registered through a generic
registrar, and serving a Let's Encrypt certificate. Every individual value
was deterministic; the *combination* described no real domain.

A `DomainFixture` fixes that by being decided once, up front, and then read
by all five mock providers. Two rules follow from it:

1. **Every fixture is internally consistent.** The IP falls inside the ASN's
   announced prefix; the nameservers belong to the DNS operator named in the
   fixture; the certificate's SANs include the hostname; the registrar and
   the registration dates come from the same story.

2. **Every fixture is derived from the target.** Named profiles are matched
   on the *exact* normalized registrable domain — never a substring, so
   `not-google.com.evil.test` can never pick up `google.com`'s
   infrastructure. Anything unmatched gets a generated fixture seeded from
   its own hostname, which is coherent in the same way without borrowing any
   named profile's values.

This is still fabrication, and it is labelled as such everywhere it surfaces:
every provider built on top of this reports a `mock_*` identity, which
`providers/source.py` registers as simulated and `EvidenceProvenance` turns
into a `simulated` status on every node and edge. Realistic-looking data that
could not be told apart from observed data would be strictly worse than the
incoherent version it replaces.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from tests.fixtures.simulated.seed import rng_for, seed_for


@dataclass(frozen=True)
class CertificateFixture:
    issuer_common_name: str
    issuer_organization: str
    subject_common_name: str
    san_names: tuple[str, ...]
    validity_days: int
    days_since_issued: int
    is_self_signed: bool = False

    @property
    def issuer(self) -> str:
        """Rendered the way a real issuer is: CN plus organization, so a mock
        issuer string and an observed one are directly comparable."""
        if self.is_self_signed:
            return "Self-signed"
        return f"{self.issuer_common_name} ({self.issuer_organization})"


@dataclass(frozen=True)
class DomainFixture:
    """Everything the mock providers need, decided once and shared."""

    hostname: str
    seed: int

    # --- network -----------------------------------------------------------
    ip_addresses: tuple[str, ...]
    ipv6_addresses: tuple[str, ...]
    asn: str
    asn_organization: str
    asn_country: str
    asn_prefix: str

    # --- naming ------------------------------------------------------------
    nameservers: tuple[str, ...]
    mail_hosts: tuple[str, ...]
    txt_records: tuple[str, ...]

    # --- registration ------------------------------------------------------
    registrar: str
    registrar_id: str
    domain_age_days: int
    registration_status: tuple[str, ...]
    registrant_organization: str | None

    # --- certificates ------------------------------------------------------
    certificate: CertificateFixture
    ct_certificate: CertificateFixture
    related_domains: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        # Coherence is the entire point of this type, so it is checked rather
        # than trusted — a named profile edited into an inconsistent state
        # should fail loudly here, not surface as a subtly wrong graph.
        network = ipaddress.ip_network(self.asn_prefix, strict=False)
        for address in self.ip_addresses:
            if ipaddress.ip_address(address) not in network:
                raise ValueError(
                    f"fixture for '{self.hostname}': {address} is outside its own ASN prefix {self.asn_prefix}"
                )
        if self.hostname not in self.certificate.san_names:
            raise ValueError(f"fixture for '{self.hostname}': certificate does not cover the hostname")


# --------------------------------------------------------------------------
# Named profiles. Matched on the exact normalized hostname (and its bare
# "www."-stripped form), never on a substring.
# --------------------------------------------------------------------------

_NAMED_PROFILES: dict[str, DomainFixture] = {}


def _register(fixture: DomainFixture) -> None:
    _NAMED_PROFILES[fixture.hostname] = fixture


_register(
    DomainFixture(
        hostname="google.com",
        seed=seed_for("google.com"),
        ip_addresses=("142.250.190.78",),
        ipv6_addresses=("2607:f8b0:4004:c07::8a",),
        asn="AS15169",
        asn_organization="Google LLC",
        asn_country="US",
        asn_prefix="142.250.0.0/15",
        nameservers=("ns1.google.com", "ns2.google.com", "ns3.google.com", "ns4.google.com"),
        mail_hosts=("smtp.google.com",),
        txt_records=("v=spf1 include:_spf.google.com ~all",),
        registrar="MarkMonitor Inc.",
        registrar_id="292",
        domain_age_days=10_200,
        registration_status=("client delete prohibited", "client transfer prohibited", "client update prohibited"),
        registrant_organization="Google LLC",
        certificate=CertificateFixture(
            issuer_common_name="WR2",
            issuer_organization="Google Trust Services",
            subject_common_name="*.google.com",
            san_names=("google.com", "*.google.com", "*.cloud.google.com"),
            validity_days=90,
            days_since_issued=18,
        ),
        ct_certificate=CertificateFixture(
            issuer_common_name="WR2",
            issuer_organization="Google Trust Services",
            subject_common_name="*.google.com",
            san_names=("google.com", "*.google.com", "*.cloud.google.com"),
            validity_days=90,
            days_since_issued=110,
        ),
        related_domains=("cloud.google.com",),
    )
)

_register(
    DomainFixture(
        hostname="example.com",
        seed=seed_for("example.com"),
        ip_addresses=("93.184.215.14",),
        ipv6_addresses=("2606:2800:21f:cb07:6820:80da:af6b:8b2c",),
        asn="AS15133",
        asn_organization="Edgecast Inc.",
        asn_country="US",
        asn_prefix="93.184.208.0/20",
        nameservers=("a.iana-servers.net", "b.iana-servers.net"),
        mail_hosts=(),  # RFC 2606 reserved: genuinely receives no mail
        txt_records=("v=spf1 -all",),
        registrar="RESERVED-Internet Assigned Numbers Authority",
        registrar_id="376",
        domain_age_days=11_000,
        registration_status=("client delete prohibited", "client transfer prohibited"),
        registrant_organization="Internet Assigned Numbers Authority",
        certificate=CertificateFixture(
            issuer_common_name="DigiCert Global G3 TLS ECC SHA384 2020 CA1",
            issuer_organization="DigiCert Inc",
            subject_common_name="*.example.com",
            san_names=("example.com", "*.example.com"),
            validity_days=365,
            days_since_issued=120,
        ),
        ct_certificate=CertificateFixture(
            issuer_common_name="DigiCert TLS RSA SHA256 2020 CA1",
            issuer_organization="DigiCert Inc",
            subject_common_name="www.example.org",
            san_names=("example.com", "www.example.com"),
            validity_days=365,
            days_since_issued=400,
        ),
    )
)

_register(
    DomainFixture(
        hostname="secure-paypal-verify-account.xyz",
        seed=seed_for("secure-paypal-verify-account.xyz"),
        ip_addresses=("45.133.1.87",),
        ipv6_addresses=(),
        asn="AS200019",
        asn_organization="Alexhost Srl",
        asn_country="MD",
        asn_prefix="45.133.0.0/16",
        nameservers=("ns1.bulkdns-cheap.net", "ns2.bulkdns-cheap.net"),
        mail_hosts=("mail.bulkdns-cheap.net",),
        txt_records=("v=spf1 +all",),
        registrar="NameSilo, LLC",
        registrar_id="1479",
        domain_age_days=6,
        registration_status=("client transfer prohibited",),
        registrant_organization=None,  # privacy-redacted, as is typical
        certificate=CertificateFixture(
            issuer_common_name="R11",
            issuer_organization="Let's Encrypt",
            subject_common_name="secure-paypal-verify-account.xyz",
            san_names=(
                "secure-paypal-verify-account.xyz",
                "paypal-verify-portal.xyz",
                "paypal-secure-id.xyz",
            ),
            validity_days=90,
            days_since_issued=3,
        ),
        ct_certificate=CertificateFixture(
            issuer_common_name="R11",
            issuer_organization="Let's Encrypt",
            subject_common_name="secure-paypal-verify-account.xyz",
            san_names=(
                "secure-paypal-verify-account.xyz",
                "paypal-verify-portal.xyz",
                "paypal-secure-id.xyz",
            ),
            validity_days=90,
            days_since_issued=3,
        ),
        related_domains=("paypal-verify-portal.xyz", "paypal-secure-id.xyz"),
    )
)

_register(
    DomainFixture(
        hostname="self-signed-portal.top",
        seed=seed_for("self-signed-portal.top"),
        ip_addresses=("179.43.163.12",),
        ipv6_addresses=(),
        asn="AS51852",
        asn_organization="Private Layer INC",
        asn_country="PA",
        asn_prefix="179.43.128.0/17",
        nameservers=("ns1.bulkdns-cheap.net", "ns2.bulkdns-cheap.net"),
        mail_hosts=(),
        txt_records=(),
        registrar="Shinjiru Technology Sdn Bhd",
        registrar_id="1741",
        domain_age_days=2,
        registration_status=("ok",),
        registrant_organization=None,
        certificate=CertificateFixture(
            issuer_common_name="self-signed-portal.top",
            issuer_organization="",
            subject_common_name="self-signed-portal.top",
            san_names=("self-signed-portal.top",),
            validity_days=365,
            days_since_issued=2,
            is_self_signed=True,
        ),
        # A self-signed certificate is essentially never submitted to a CT
        # log, so this domain's CT record is an unrelated earlier issuance —
        # exactly the live-vs-CT divergence the graph now keeps separate.
        ct_certificate=CertificateFixture(
            issuer_common_name="R10",
            issuer_organization="Let's Encrypt",
            subject_common_name="self-signed-portal.top",
            san_names=("self-signed-portal.top",),
            validity_days=90,
            days_since_issued=200,
        ),
    )
)


# --------------------------------------------------------------------------
# Generated fallback for anything unnamed.
# --------------------------------------------------------------------------

# Deliberately *not* the real operators used by the named profiles above: a
# generated fixture must never look like it borrowed Google's or IANA's
# infrastructure. These are invented operators, chosen to be obviously
# generic while still forming a coherent story.
_HOSTING_OPERATORS: tuple[tuple[str, str, str, str], ...] = (
    # (organization, country, prefix, nameserver suffix)
    ("Continental Hosting Group", "DE", "185.62.0.0/16", "continental-dns.net"),
    ("Regional Fiber & Compute Co.", "US", "198.51.100.0/24", "rfc-dns.net"),
    ("Northwind Cloud Services", "NL", "203.0.113.0/24", "northwind-ns.net"),
    ("Meridian Datacentres", "SG", "103.28.0.0/16", "meridian-dns.net"),
)
_BULK_OPERATORS: tuple[tuple[str, str, str, str], ...] = (
    ("Bulk Hosting Networks Ltd.", "SC", "45.135.0.0/16", "bulkdns-cheap.net"),
    ("Anonymized Cloud Group", "SC", "91.204.0.0/16", "anon-ns.net"),
    ("Offshore Compute Partners", "PA", "193.42.96.0/22", "offshore-ns.net"),
)
_ESTABLISHED_REGISTRARS: tuple[tuple[str, str], ...] = (
    ("Gandi SAS", "81"),
    ("Tucows Domains Inc.", "69"),
    ("CSC Corporate Domains, Inc.", "299"),
)
_BUDGET_REGISTRARS: tuple[tuple[str, str], ...] = (
    ("NameSilo, LLC", "1479"),
    ("Porkbun LLC", "1861"),
    ("Hostinger Operations UAB", "1636"),
)
_PUBLIC_CAS: tuple[tuple[str, str], ...] = (
    ("R11", "Let's Encrypt"),
    ("E6", "Let's Encrypt"),
    ("Sectigo RSA Domain Validation Secure Server CA", "Sectigo Limited"),
    ("GTS CA 1P5", "Google Trust Services"),
)


def _address_in(prefix: str, offset: int) -> str:
    """Pick a stable host address inside `prefix`, so the IP and the ASN
    prefix a fixture reports can never disagree."""
    network = ipaddress.ip_network(prefix, strict=False)
    usable = network.num_addresses - 2
    return str(network.network_address + 1 + (offset % max(usable, 1)))


def _generated_fixture(hostname: str, *, is_suspicious: bool, domain_age_days: int, is_self_signed: bool) -> DomainFixture:
    rng = rng_for(f"fixture:{hostname}")
    seed = seed_for(hostname)

    operators = _BULK_OPERATORS if is_suspicious else _HOSTING_OPERATORS
    organization, country, prefix, ns_suffix = operators[seed % len(operators)]
    registrars = _BUDGET_REGISTRARS if is_suspicious else _ESTABLISHED_REGISTRARS
    registrar, registrar_id = registrars[seed % len(registrars)]

    # One ASN per operator, stable across every domain that lands on it —
    # the same way a real hosting provider announces one network for many
    # customers, rather than a fresh ASN per domain. `fixture_for_address`
    # recomputes it identically, so a reverse lookup on any address in this
    # prefix returns this same ASN.
    asn = _operator_asn(organization)
    addresses = tuple(_address_in(prefix, rng.randrange(1, 60000)) for _ in range(1 if is_suspicious else 2))

    ca_cn, ca_org = _PUBLIC_CAS[seed % len(_PUBLIC_CAS)]
    san_names: tuple[str, ...] = (hostname, f"www.{hostname}")
    certificate = CertificateFixture(
        issuer_common_name=hostname if is_self_signed else ca_cn,
        issuer_organization="" if is_self_signed else ca_org,
        subject_common_name=hostname,
        san_names=san_names,
        validity_days=365 if is_self_signed else 90,
        days_since_issued=min(domain_age_days, 30 + (seed % 50)),
        is_self_signed=is_self_signed,
    )

    return DomainFixture(
        hostname=hostname,
        seed=seed,
        ip_addresses=addresses,
        ipv6_addresses=(),
        asn=asn,
        asn_organization=organization,
        asn_country=country,
        asn_prefix=prefix,
        nameservers=(f"ns1.{ns_suffix}", f"ns2.{ns_suffix}"),
        mail_hosts=(f"mail.{ns_suffix}",) if is_suspicious else (f"mx.{hostname}",),
        txt_records=("v=spf1 +all",) if is_suspicious else ("v=spf1 -all",),
        registrar=registrar,
        registrar_id=registrar_id,
        domain_age_days=domain_age_days,
        registration_status=("client transfer prohibited",),
        registrant_organization=None,
        certificate=certificate,
        # Unless the live certificate is self-signed (and so never logged),
        # the CT record is the same certificate: a domain that has not
        # rotated CAs genuinely has matching live and logged certificates.
        ct_certificate=CertificateFixture(
            issuer_common_name=ca_cn,
            issuer_organization=ca_org,
            subject_common_name=hostname,
            san_names=san_names,
            validity_days=90,
            days_since_issued=certificate.days_since_issued + (200 if is_self_signed else 0),
        ),
        related_domains=(),
    )


def resolve_fixture(hostname: str) -> DomainFixture:
    """The one entry point every mock provider calls.

    Named profiles are matched on the exact normalized hostname and on its
    bare form with a leading "www." removed — never on a substring, so a
    lookalike such as `google.com.login-verify.test` resolves to its own
    generated fixture rather than inheriting Google's infrastructure.
    """
    from tests.fixtures.simulated.profile import build_domain_profile

    normalized = hostname.strip().rstrip(".").lower()
    for candidate in (normalized, normalized.removeprefix("www.")):
        named = _NAMED_PROFILES.get(candidate)
        if named is not None:
            # Re-keyed to the hostname actually asked about, so a "www."
            # lookup does not silently report the bare domain's name while
            # keeping the rest of the profile's (coherent) infrastructure.
            if named.hostname == normalized:
                return named
            return DomainFixture(
                **{
                    **named.__dict__,
                    "hostname": normalized,
                    "certificate": CertificateFixture(
                        **{**named.certificate.__dict__, "san_names": (normalized, *named.certificate.san_names)}
                    ),
                    "ct_certificate": CertificateFixture(
                        **{**named.ct_certificate.__dict__, "san_names": (normalized, *named.ct_certificate.san_names)}
                    ),
                }
            )

    profile = build_domain_profile(normalized)
    return _generated_fixture(
        normalized,
        is_suspicious=profile.has_brand_lookalike or profile.uses_free_tld or profile.has_suspicious_keyword,
        domain_age_days=profile.domain_age_days,
        is_self_signed=profile.is_self_signed,
    )


@dataclass(frozen=True)
class NetworkFixture:
    """What the ASN mock can say about an address, having never seen a hostname."""

    asn: str
    asn_organization: str
    asn_country: str
    asn_prefix: str


def _operator_asn(organization: str) -> str:
    """One ASN per operator, stable everywhere it is referenced."""
    return f"AS{60000 + (seed_for(organization) % 5000)}"


def fixture_for_address(ip_address: str) -> NetworkFixture:
    """Which network announces `ip_address`, answered by containment.

    A real ASN lookup maps an address to the network that actually contains
    it. The previous mock hashed the address string into an unrelated ASN and
    an unrelated prefix, so an investigation could report "203.0.113.10 is
    announced by AS32026, prefix 45.11.0.0/16" — a statement that is not
    merely fabricated but self-contradictory. Answering by containment keeps
    the relationship true within the fixture world.

    An address outside every known prefix still gets a deterministic answer,
    but one derived from its own /16/, so the prefix it reports always
    contains it.
    """
    address = ipaddress.ip_address(ip_address)

    for named in _NAMED_PROFILES.values():
        if address in ipaddress.ip_network(named.asn_prefix, strict=False):
            return NetworkFixture(
                asn=named.asn,
                asn_organization=named.asn_organization,
                asn_country=named.asn_country,
                asn_prefix=named.asn_prefix,
            )

    for organization, country, prefix, _ in (*_HOSTING_OPERATORS, *_BULK_OPERATORS):
        if address in ipaddress.ip_network(prefix, strict=False):
            return NetworkFixture(
                asn=_operator_asn(organization),
                asn_organization=organization,
                asn_country=country,
                asn_prefix=prefix,
            )

    supernet = ipaddress.ip_network(f"{ip_address}/16" if address.version == 4 else f"{ip_address}/32", strict=False)
    organization, country, _, _ = _HOSTING_OPERATORS[seed_for(str(supernet)) % len(_HOSTING_OPERATORS)]
    return NetworkFixture(
        asn=_operator_asn(f"{organization}:{supernet}"),
        asn_organization=organization,
        asn_country=country,
        asn_prefix=str(supernet),
    )


def _assert_no_overlapping_prefixes() -> None:
    """No two networks in the fixture world may announce overlapping space.

    A named profile that reuses a generated operator's prefix under a
    different ASN makes `fixture_for_address` answer one thing while
    `resolve_fixture` answers another — the same class of contradiction as an
    IP outside its own ASN prefix, one level up. Checked at import so it
    fails on the edit that introduces it.
    """
    networks: list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network]] = [
        *((f"profile {f.hostname}", ipaddress.ip_network(f.asn_prefix, strict=False)) for f in _NAMED_PROFILES.values()),
        *((f"operator {org}", ipaddress.ip_network(prefix, strict=False)) for org, _, prefix, _ in (*_HOSTING_OPERATORS, *_BULK_OPERATORS)),
    ]
    for i, (name_a, net_a) in enumerate(networks):
        for name_b, net_b in networks[i + 1 :]:
            if net_a.version == net_b.version and net_a.overlaps(net_b):
                raise ValueError(f"fixture networks overlap: {name_a} ({net_a}) and {name_b} ({net_b})")


_assert_no_overlapping_prefixes()


def named_fixture_hostnames() -> tuple[str, ...]:
    """The exact hostnames that have a hand-written profile — used by tests
    and by `backend/README.md`'s enrichment section."""
    return tuple(sorted(_NAMED_PROFILES))
