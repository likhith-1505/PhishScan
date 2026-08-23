"""Deterministic lexical heuristics over a submitted hostname.

**Every value here is computed from the hostname string itself.** Nothing is
seeded from a hash, nothing is sampled, and nothing consults a per-domain
table. That is the whole reason this module exists separately from the
providers: it is the one part of the assessment layer that can honestly
produce a number today, because it needs no external data and no trained
model — only the string the user typed.

What it is *not*: a model. These are four hand-written rules with hand-chosen
weights, not a calibrated classifier, and the product reports them as
`EXPERIMENTAL` for exactly that reason. They will be replaced by the trained
semantic model; until then they are at least genuinely derived from the input.

This replaces a version that lived under `mocks/` and added
`(seed % 21) - 10` of hash-derived noise to the score, plus a wholly invented
`confidence` of `60 + (seed % 35)`. Those were fabricated values presented as
model output — a hostname's score moved by up to twenty points based on
nothing but a digest of its own characters.
"""

from __future__ import annotations

from dataclasses import dataclass

# Terms that appear disproportionately in credential-harvesting hostnames.
# A hand-picked list, not a learned vocabulary.
CREDENTIAL_KEYWORDS: tuple[str, ...] = (
    "login",
    "secure",
    "verify",
    "account",
    "update",
    "signin",
    "wallet",
    "confirm",
)

# (token, the brand's own registrable domain). The second element is what makes
# this a lookalike check rather than a substring match: a hostname *within* the
# brand's own domain is, definitionally, not impersonating it — matching on the
# bare token alone classified `support.microsoft.com` and `aws.amazon.com` as
# brand impersonation.
#
# A brand *reference* list is inherent to any impersonation check; it is not a
# list of domains trusted to be safe, and there is no scoring exemption keyed
# on domain name anywhere in this module.
BRAND_DOMAINS: tuple[tuple[str, str], ...] = (
    ("paypal", "paypal.com"),
    ("microsoft", "microsoft.com"),
    ("google", "google.com"),
    ("apple", "apple.com"),
    ("amazon", "amazon.com"),
    ("bankofamerica", "bankofamerica.com"),
    ("chase", "chase.com"),
)

# TLDs with near-zero registration cost, which is what makes them attractive
# for domains intended to be discarded within days.
LOW_COST_TLDS: tuple[str, ...] = (".xyz", ".top", ".zip", ".tk", ".click", ".icu")

_BRAND_LOOKALIKE_WEIGHT = 45.0
_CREDENTIAL_KEYWORD_WEIGHT = 20.0
_LOW_COST_TLD_WEIGHT = 15.0


@dataclass(frozen=True)
class LexicalAssessment:
    """What the hostname string alone supports, and nothing more."""

    hostname: str
    matched_brand: str | None
    credential_keyword: str | None
    low_cost_tld: str | None
    subdomain_depth: int
    score: float
    """0-100, the sum of the weights above. Zero means no rule matched — which
    is a real statement about the hostname, not a low-confidence guess."""


def _is_within(hostname: str, domain: str) -> bool:
    """Whether `hostname` is `domain` itself or a subdomain of it.

    Compared at a label boundary, never as a substring: `notgoogle.com` is not
    within `google.com`, and `google.com.evil.test` is not either.
    """
    return hostname == domain or hostname.endswith(f".{domain}")


def matched_brand_for(hostname: str) -> str | None:
    """The brand this hostname references without belonging to, if any.

    Known limitation: a brand's *other* registrable domains are not known
    here, so a legitimate host such as `login.microsoftonline.com` still
    matches. Enumerating them would be a hardcoded allow-list; distinguishing
    them properly needs the labelled dataset.
    """
    for token, official_domain in BRAND_DOMAINS:
        if token in hostname and not _is_within(hostname, official_domain):
            return token
    return None


def assess_hostname(hostname: str) -> LexicalAssessment:
    """Score `hostname` on lexical grounds alone. Pure function, no I/O."""
    lowered = hostname.lower()

    matched_brand = matched_brand_for(lowered)
    credential_keyword = next((k for k in CREDENTIAL_KEYWORDS if k in lowered), None)
    low_cost_tld = next((t for t in LOW_COST_TLDS if lowered.endswith(t)), None)

    score = 0.0
    if matched_brand is not None:
        score += _BRAND_LOOKALIKE_WEIGHT
    if credential_keyword is not None:
        score += _CREDENTIAL_KEYWORD_WEIGHT
    if low_cost_tld is not None:
        score += _LOW_COST_TLD_WEIGHT

    return LexicalAssessment(
        hostname=lowered,
        matched_brand=matched_brand,
        credential_keyword=credential_keyword,
        low_cost_tld=low_cost_tld,
        subdomain_depth=lowered.count("."),
        score=min(100.0, score),
    )
