"""The single fabricated "domain profile" every mock provider and detector reads from.

MOCK DATA ONLY. Nothing here is a real detection rule — it is a small,
deterministic fixture generator that gives every mock component (DNS,
RDAP, certificate transparency, ASN, the semantic/graph detectors, finding
generation) a *consistent* story about a given hostname, the same way the
frontend's own mock generator (`mocks/investigations.ts`) works. Replacing
any one mock component with a real implementation should never require
touching this file — real implementations don't use it at all.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict

from mocks.seed import rng_for, seed_for

SUSPICIOUS_KEYWORDS = (
    "login",
    "secure",
    "verify",
    "account",
    "update",
    "signin",
    "wallet",
    "confirm",
)
BRAND_LOOKALIKES = ("paypal", "microsoft", "google", "apple", "amazon", "bankofamerica", "chase")
KNOWN_BRANDS = (
    "google.com",
    "apple.com",
    "microsoft.com",
    "amazon.com",
    "wikipedia.org",
    "github.com",
)
FREE_TLDS = (".xyz", ".top", ".zip", ".tk", ".click", ".icu")


class DomainMockProfile(BaseModel):
    model_config = ConfigDict(frozen=True)

    hostname: str
    seed: int
    is_known_brand: bool
    has_brand_lookalike: bool
    matched_brand: str | None
    has_suspicious_keyword: bool
    uses_free_tld: bool
    domain_age_days: int
    is_self_signed: bool
    base_score: float


def _bare_hostname(hostname: str) -> str:
    return hostname.removeprefix("www.")


def build_domain_profile(hostname: str) -> DomainMockProfile:
    hostname = hostname.lower()
    seed = seed_for(hostname)
    bare = _bare_hostname(hostname)

    is_known_brand = bare in KNOWN_BRANDS
    matched_brand = next((b for b in BRAND_LOOKALIKES if b in hostname), None) if not is_known_brand else None
    has_brand_lookalike = matched_brand is not None
    has_suspicious_keyword = any(keyword in hostname for keyword in SUSPICIOUS_KEYWORDS)
    uses_free_tld = any(hostname.endswith(tld) for tld in FREE_TLDS)
    domain_age_days = 4000 + (seed % 3000) if is_known_brand else seed % 60

    score = float(seed % 18)
    if is_known_brand:
        score = float(seed % 6)
    if has_brand_lookalike:
        score += 45
    if has_suspicious_keyword:
        score += 20
    if uses_free_tld:
        score += 15
    if domain_age_days < 30:
        score += 15
    score = max(2.0, min(98.0, score))

    is_self_signed = uses_free_tld and seed % 3 == 0

    return DomainMockProfile(
        hostname=hostname,
        seed=seed,
        is_known_brand=is_known_brand,
        has_brand_lookalike=has_brand_lookalike,
        matched_brand=matched_brand,
        has_suspicious_keyword=has_suspicious_keyword,
        uses_free_tld=uses_free_tld,
        domain_age_days=domain_age_days,
        is_self_signed=is_self_signed,
        base_score=score,
    )


def mock_ip_for(hostname: str) -> str:
    rng = rng_for(f"ip:{hostname}")
    return f"{rng.randint(10, 209)}.{rng.randint(10, 99)}.{rng.randint(1, 250)}.{rng.randint(1, 254)}"


def mock_asn_for(hostname: str) -> str:
    seed = seed_for(f"asn:{hostname}")
    return f"AS{20000 + (seed % 45000)}"
