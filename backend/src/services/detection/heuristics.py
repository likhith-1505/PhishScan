"""Deterministic lexical heuristics over a submitted hostname.

**Every value here is computed from the hostname string itself.** Nothing is
seeded from a hash, nothing is sampled, and nothing consults a per-domain
table. That is the whole reason this module exists separately from the
providers: it is the one part of the assessment layer that can honestly
produce a number today, because it needs no external data and no trained
model — only the string the user typed.

What it is *not*: a model. Three hand-written scoring rules with hand-chosen
weights — a brand token outside the brand's own domain (45), a credential
keyword (20), a low-cost TLD (15) — plus `subdomain_depth`, which is reported
for context and never scored. Maximum reachable score is therefore 80, not
100. This is not a calibrated classifier, and the product reports it as
`EXPERIMENTAL` for exactly that reason. It will be replaced by the trained
character-level semantic model; the point of keeping an honest, purely
lexical baseline is that the two can then be compared as separate modalities
— which only holds if no infrastructure signal ever leaks in here.

Both token rules match on **whole tokens** (see `hostname_tokens`), never on
raw substrings. A substring test has no notion of where a word begins, and
scored `pineapple.example` as impersonating Apple and `purchase.com` as
impersonating Chase, at the heaviest weight in the module.

This replaces a version that lived under `mocks/` and added
`(seed % 21) - 10` of hash-derived noise to the score, plus a wholly invented
`confidence` of `60 + (seed % 35)`. Those were fabricated values presented as
model output — a hostname's score moved by up to twenty points based on
nothing but a digest of its own characters.
"""

from __future__ import annotations

import re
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
    """How many labels sit *in front of* the registrable-looking last two —
    `example.com` is 0, `www.example.com` is 1.

    Reported, never scored: it contributes nothing to `score` below. It used
    to be `hostname.count(".")`, which is the label count minus one, not the
    subdomain count: it called `example.com` one subdomain deep when it has
    none, and it disagreed by exactly one with the identically-named feature
    the ML encoder computes (`ml/graphsage/features.py`, `max(0, labels - 2)`),
    so two parts of the codebase reported different numbers for one concept.
    This is the encoder's definition, which is the one that matches the word.

    An approximation, and deliberately the same approximation the encoder
    already documents: without a public suffix list `bbc.co.uk` reads as one
    level deep. That is why this is displayed and not scored."""

    score: float
    """0-100, the sum of the weights above. Zero means no rule matched — which
    is a real statement about the hostname, not a low-confidence guess."""


def _is_within(hostname: str, domain: str) -> bool:
    """Whether `hostname` is `domain` itself or a subdomain of it.

    Compared at a label boundary, never as a substring: `notgoogle.com` is not
    within `google.com`, and `google.com.evil.test` is not either.
    """
    return hostname == domain or hostname.endswith(f".{domain}")


# Anything that is not alphanumeric separates one token from the next. That is
# every DNS label boundary (`.`) plus the separators that appear *inside* a
# label — `-` overwhelmingly, `_` occasionally.
_TOKEN_SEPARATOR = re.compile(r"[^a-z0-9]+")


def hostname_tokens(hostname: str) -> frozenset[str]:
    """The distinct alphanumeric tokens in `hostname`.

    `login.microsoftonline.com` -> `{login, microsoftonline, com}`;
    `evil-microsoft.example` -> `{evil, microsoft, example}`.

    Both rules below match against these rather than against the raw string,
    because a bare `token in hostname` substring test has no notion of where a
    word starts or ends. That produced a large class of false positives whose
    common shape was "a brand or keyword happens to be spelled inside a longer,
    unrelated word": `pineapple.example` and `snapplebeverages.example` matched
    `apple`, `purchase.com` matched `chase`, `amazonia.example` matched
    `amazon`, `accountants.example` matched `account`, `bloginfo.example`
    matched `login`, `insecure-lab.test` matched `secure`. Each of those
    scored as though the hostname referenced a brand or advertised a login
    page, and the brand rule is the single heaviest weight here.
    """
    return frozenset(token for token in _TOKEN_SEPARATOR.split(hostname.lower()) if token)


def matched_brand_for(hostname: str) -> str | None:
    """The brand this hostname references without belonging to, if any.

    Two conditions, both required: the brand appears as a whole token, and the
    hostname is not inside the brand's own domain. The second is what
    separates `support.microsoft.com` (a subdomain of the brand) from
    `evil-microsoft.example` (the brand's name inside somebody else's domain).

    The token requirement also resolves, structurally rather than by
    exception, the case this rule was previously known to get wrong:
    `login.microsoftonline.com` tokenizes to `microsoftonline`, which is not
    the token `microsoft`, so it no longer reads as impersonation. That is not
    a claim to know Microsoft owns that domain — it is the narrower and
    defensible observation that `microsoftonline` is a different word. No
    allow-list, and no domain gets a scoring exemption.

    Known limitation, accepted deliberately: a brand concatenated with other
    text inside one token — `microsoftverify.example` — is one token and does
    not match. Catching it needs sub-token similarity (typo/edit distance),
    which is a different rule with a different false-positive profile, not a
    loosening of this one. Detecting a brand's *other* registrable domains
    still needs the labelled dataset.
    """
    tokens = hostname_tokens(hostname)
    for token, official_domain in BRAND_DOMAINS:
        if token in tokens and not _is_within(hostname.lower(), official_domain):
            return token
    return None


def assess_hostname(hostname: str) -> LexicalAssessment:
    """Score `hostname` on lexical grounds alone. Pure function, no I/O."""
    lowered = hostname.lower()
    # Tokenized once and shared by both token rules below, so the same string
    # is never split twice.
    tokens = hostname_tokens(lowered)

    matched_brand = next(
        (
            token
            for token, official_domain in BRAND_DOMAINS
            if token in tokens and not _is_within(lowered, official_domain)
        ),
        None,
    )
    # Whole tokens, for the same reason as the brand rule above.
    credential_keyword = next((k for k in CREDENTIAL_KEYWORDS if k in tokens), None)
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
        # Empty labels dropped before counting. `normalize_url` already strips
        # the DNS root dot, so a production hostname never arrives with one,
        # but this is a pure public function and a trailing dot must not read
        # as an extra level: `example.com.` is not one subdomain deep.
        subdomain_depth=max(0, len([label for label in lowered.split(".") if label]) - 2),
        score=min(100.0, score),
    )
