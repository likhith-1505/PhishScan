"""URL-structure diagnostic groups for the semantic branch.

There is no graph cold-start concept here — a URL string has no
neighbourhood to be sparse or dense in, and this module deliberately does
not invent an analogue (see this milestone's spec). What it does track,
label-independently, is exactly what the spec asks for instead: whether a
test sample's target domain was seen during training, whether its
normalized URL is unusually long, whether it was truncated by the
tokenizer, and whether it's an IDN/punycode hostname. Each is an
independent boolean flag, not a mutually-exclusive bucket like the graph
branch's `ColdStartGroup` — a URL can be both long *and* IDN, for instance.

None of these flags ever reads `.label` — verified both behaviourally and
structurally in `tests/ml/semantic/test_url_groups.py`, the same technique
`ml.dataset.cold_start` uses for the same guarantee on the graph side.
"""

from __future__ import annotations

from enum import StrEnum

from ml.dataset.types import NormalizedSample
from ml.semantic.tokenizer import CharTokenizer, CharTokenizerConfig

DEFAULT_LONG_URL_THRESHOLD = 100
"""Characters. A fixed, documented default — not derived from any
dataset's distribution, and not the same thing as `max_sequence_length`
(a URL can be "long" by this threshold without being truncated, and vice
versa if the threshold were raised)."""


class UrlDiagnosticFlag(StrEnum):
    LONG_URL = "long_url"
    TRUNCATED = "truncated"
    IDN_PUNYCODE = "idn_punycode"
    UNSEEN_TARGET_DOMAIN = "unseen_target_domain"


def _is_idn_punycode(hostname: str) -> bool:
    return any(label.startswith("xn--") for label in hostname.split("."))


def compute_flags(
    sample: NormalizedSample,
    *,
    train_domains: frozenset[str],
    tokenizer: CharTokenizer,
    long_url_threshold: int = DEFAULT_LONG_URL_THRESHOLD,
) -> dict[UrlDiagnosticFlag, bool]:
    tokenized = tokenizer.encode(sample.normalized_url.canonical)
    return {
        UrlDiagnosticFlag.LONG_URL: len(sample.normalized_url.canonical) > long_url_threshold,
        UrlDiagnosticFlag.TRUNCATED: tokenized.truncated,
        UrlDiagnosticFlag.IDN_PUNYCODE: _is_idn_punycode(sample.normalized_url.hostname),
        UrlDiagnosticFlag.UNSEEN_TARGET_DOMAIN: sample.target_domain not in train_domains,
    }


def stratify_by_flag(
    test_samples: list[NormalizedSample],
    train_samples: list[NormalizedSample],
    *,
    max_sequence_length: int,
    long_url_threshold: int = DEFAULT_LONG_URL_THRESHOLD,
) -> dict[UrlDiagnosticFlag, list[NormalizedSample]]:
    """For every flag, the subset of `test_samples` matching it — groups are
    independent, not partitions (a sample can appear in more than one, or
    none)."""
    tokenizer = CharTokenizer(CharTokenizerConfig(max_sequence_length=max_sequence_length))
    train_domains = frozenset(s.target_domain for s in train_samples)

    groups: dict[UrlDiagnosticFlag, list[NormalizedSample]] = {flag: [] for flag in UrlDiagnosticFlag}
    for sample in test_samples:
        flags = compute_flags(sample, train_domains=train_domains, tokenizer=tokenizer, long_url_threshold=long_url_threshold)
        for flag, matched in flags.items():
            if matched:
                groups[flag].append(sample)
    return groups
