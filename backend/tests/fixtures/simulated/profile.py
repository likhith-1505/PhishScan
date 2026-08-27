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
from tests.fixtures.simulated.seed import seed_for

from services.detection.heuristics import hostname_tokens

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
# (token, the brand's own registrable domain). The second element is what
# makes this a lookalike check rather than a substring check: a hostname
# *within* the brand's own domain is, definitionally, not impersonating it.
#
# Matching on the bare token alone classified `docs.google.com`,
# `aws.amazon.com` and `support.microsoft.com` as brand impersonation, and
# pushed `login.microsoftonline.com` — Microsoft's production sign-in
# endpoint — to a `phishing` verdict at risk 83.5.
#
# This is a brand *reference* list, which any impersonation check needs by
# construction; it is not a list of domains trusted to be safe. The
# `KNOWN_BRANDS` allow-list that used to sit here and suppress scoring for
# six specific domains has been removed — see `build_domain_profile`.
BRAND_LOOKALIKES: tuple[tuple[str, str], ...] = (
    ("paypal", "paypal.com"),
    ("microsoft", "microsoft.com"),
    ("google", "google.com"),
    ("apple", "apple.com"),
    ("amazon", "amazon.com"),
    ("bankofamerica", "bankofamerica.com"),
    ("chase", "chase.com"),
)

# Used only to give the *fixture generator* a plausible registration age for a
# well-known domain (see `mocks/fixtures.py`). Deliberately has no influence on
# `base_score` — a scoring allow-list keyed on specific domain names is exactly
# the hardcoded "known good" list this audit removed.
LONG_ESTABLISHED_DOMAINS = (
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


def _is_within(hostname: str, domain: str) -> bool:
    """Whether `hostname` is `domain` itself or a subdomain of it.

    Compared at a label boundary, never as a substring: `notgoogle.com` is not
    within `google.com`, and `google.com.evil.test` is not either.
    """
    return hostname == domain or hostname.endswith(f".{domain}")


def matched_brand_for(hostname: str) -> str | None:
    """The brand this hostname references without belonging to, if any.

    Returns `None` when the hostname sits inside the brand's own domain — that
    is the entire difference between "references a brand" and "impersonates
    one".

    Matching is on whole tokens, via the production tokenizer
    (`services.detection.heuristics.hostname_tokens`) rather than a second
    copy of the rule. This file had its own `token in hostname` substring
    test, which carried the identical false-positive bug the production rule
    did — `pineapple.example` matching `apple` — and, because
    `tests/test_detection_false_positives.py` imports *this* function rather
    than the shipped one, those tests were asserting brand-matching
    correctness against a copy that does not ship. Sharing the tokenizer is
    what stops the two drifting again.

    Known limitation, same as production: a brand's *other* registrable
    domains are not known here, so recognising them needs the labelled
    dataset rather than a hardcoded allow-list.
    """
    tokens = hostname_tokens(hostname)
    for token, official_domain in BRAND_LOOKALIKES:
        if token in tokens and not _is_within(hostname, official_domain):
            return token
    return None


def build_domain_profile(hostname: str) -> DomainMockProfile:
    hostname = hostname.lower()
    seed = seed_for(hostname)
    bare = _bare_hostname(hostname)

    is_known_brand = bare in LONG_ESTABLISHED_DOMAINS
    matched_brand = matched_brand_for(hostname)
    has_brand_lookalike = matched_brand is not None
    has_suspicious_keyword = any(keyword in hostname_tokens(hostname) for keyword in SUSPICIOUS_KEYWORDS)
    uses_free_tld = any(hostname.endswith(tld) for tld in FREE_TLDS)
    # Fixture-only, and fabricated. Never read by `score` below — see the
    # comment there.
    domain_age_days = 4000 + (seed % 3000) if is_known_brand else seed % 60

    score = float(seed % 18)
    if has_brand_lookalike:
        score += 45
    if has_suspicious_keyword:
        score += 20
    if uses_free_tld:
        score += 15
    # `domain_age_days` deliberately does NOT contribute here. It is derived
    # from a hash of the hostname, and `MockSemanticDetector` reads this score
    # in *real* mode too — so a fabricated age was steering real verdicts, and
    # steering them wrongly: cloudflare.com hashes to 3 days old against an
    # actual RDAP registration age of 6394. Domain age is already surfaced as
    # a finding by `FindingEngine`, from the real RDAP observation.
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

