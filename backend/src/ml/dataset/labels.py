"""The one canonical label this pipeline ever trains against.

Every dataset source has its own labeling convention (PhishTank's feed is
phishing-only and implies "verified phishing" by inclusion; OpenPhish's feed
is likewise phishing-only; a generic CSV might use `0`/`1`, `"legit"`/
`"phish"`, `"good"`/`"bad"`, ...). This module is the single place that
vocabulary gets collapsed into exactly two values — no third class, no
"unknown" label smuggled in as data. A record that can't be mapped to one of
the two is a parsing failure (`DatasetErrorCode.UNPARSEABLE_RECORD`), not a
silent third category.
"""

from __future__ import annotations

from enum import StrEnum

from ml.dataset.errors import DatasetError, DatasetErrorCode


class Label(StrEnum):
    LEGITIMATE = "legitimate"
    PHISHING = "phishing"

    @property
    def is_phishing(self) -> bool:
        return self is Label.PHISHING


# Every string variant a source's raw label might arrive as, lowercased.
# Extending this is the *only* place a new source's label vocabulary should
# ever need to be taught to the pipeline.
_PHISHING_ALIASES = frozenset({"phishing", "phish", "bad", "malicious", "1", "true", "yes"})
_LEGITIMATE_ALIASES = frozenset({"legitimate", "legit", "good", "benign", "0", "false", "no"})


def normalize_label(raw: str, *, source: str) -> Label:
    """Map a source-specific raw label string onto the canonical binary task.

    Case- and whitespace-insensitive. Raises `DatasetError` (never returns a
    third value, never guesses) when `raw` isn't recognized — a caller that
    wants to skip unrecognized rows should catch this explicitly rather than
    have it silently default to one class.
    """
    normalized = raw.strip().lower()
    if normalized in _PHISHING_ALIASES:
        return Label.PHISHING
    if normalized in _LEGITIMATE_ALIASES:
        return Label.LEGITIMATE
    raise DatasetError(
        DatasetErrorCode.UNPARSEABLE_RECORD,
        f"source '{source}' produced an unrecognized label {raw!r} — add it to labels.py's alias sets "
        "if it's a genuine legitimate/phishing variant, don't guess.",
    )
