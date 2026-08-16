"""Deterministic synthetic URL examples for the semantic branch's tests —
never a claim about real phishing prevalence or real URL characteristics,
purely fixture data for unit/regression testing (see this milestone's
spec, section 18). Legitimate/phishing-*looking* only in the sense of
resembling common patterns discussed in public phishing-awareness
material; none of this is drawn from or represents an actual dataset.
"""

from __future__ import annotations

from datetime import UTC, datetime

from ml.dataset.labels import Label
from ml.dataset.types import NormalizedSample, TemporalConfidence
from services.investigation.url_normalization import normalize_url

REFERENCE_TIME = datetime(2026, 1, 1, tzinfo=UTC)

LEGITIMATE_LOOKING_URLS = (
    "https://www.example.com/",
    "https://accounts.example.org/login",
    "https://shop.example.net/cart?id=42",
)

PHISHING_LOOKING_URLS = (
    "https://example-com.security-check.example/login/verify",
    "https://secure-login.example.com.example-verify.example/account/update",
    "https://192.168.1.1.example-bank.example/wp-admin/confirm.php?user=1&token=abc123",
)

LONG_URL = "https://example.com/" + "a" * 300 + "?ref=" + "b" * 100

UNUSUAL_SUBDOMAIN_URL = "https://a.b.c.d.e.f.g.example.com/path"

SUSPICIOUS_PATH_URL = "https://example.com/wp-admin/../../etc/passwd%00.php"

QUERY_PARAMETER_URL = "https://example.com/redirect?url=https%3A%2F%2Fattacker.example&session=deadbeef"

IDN_PUNYCODE_URL = "https://xn--e1aybc.xn--p1ai/login"
"""A punycode-encoded (already-ASCII, IDNA-transcribed) hostname — the form
`normalize_url` passes through unchanged, since it never IDNA-encodes on
its own; see `ml/semantic/__init__.py`."""

RAW_UNICODE_URL = "https://райффейзен.example/login"
"""A raw (non-punycode) Unicode hostname — exercises the tokenizer's
out-of-vocabulary handling (`<unk>`), not a claim that `normalize_url`
would accept this as a real hostname in every case."""


def make_normalized_sample(
    *,
    sample_id: str,
    url: str,
    label: Label = Label.LEGITIMATE,
    reference_time: datetime = REFERENCE_TIME,
    reference_time_confidence: TemporalConfidence = TemporalConfidence.SOURCE_TIMESTAMP,
    source: str = "synthetic",
    source_id: str | None = None,
) -> NormalizedSample:
    normalized_url = normalize_url(url)
    return NormalizedSample(
        sample_id=sample_id,
        source=source,
        source_id=source_id,
        normalized_url=normalized_url,
        target_domain=normalized_url.hostname,
        label=label,
        reference_time=reference_time,
        reference_time_confidence=reference_time_confidence,
        observed_at=reference_time,
        collected_at=reference_time,
    )
