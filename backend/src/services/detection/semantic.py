"""The semantic-detector boundary: reads URL structure, nothing else.

`LexicalSemanticDetector` is the current implementation and is deliberately
*not* named "Mock": every number it returns is computed from the submitted
hostname by the rules in `services/detection/heuristics.py`. It is a small
set of hand-written rules with hand-chosen weights — not a trained model —
which is why every investigation reports `modelStatus: not_deployed` and the
product labels the assessment EXPERIMENTAL.

The previous implementation read a hash-seeded "domain profile" and added
`(seed % 21) - 10` to the score, plus a `confidence` of `60 + (seed % 35)`.
Those were invented values presented as model output. There is no confidence
here now, because nothing in this build can honestly produce one.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from domain.investigation.url import NormalizedUrl
from domain.models.detection import SemanticSignal, SignalFeature
from services.detection.heuristics import assess_hostname


class SemanticDetector(ABC):
    @abstractmethod
    async def predict(self, url: NormalizedUrl) -> SemanticSignal:
        """Score `url`'s lexical/structural properties, independent of any infrastructure data."""
        raise NotImplementedError


class LexicalSemanticDetector(SemanticDetector):
    """Deterministic lexical rules over the hostname. No model, no randomness."""

    async def predict(self, url: NormalizedUrl) -> SemanticSignal:
        assessment = assess_hostname(url.hostname)

        features: list[SignalFeature] = []
        if assessment.matched_brand:
            features.append(SignalFeature(name="brand_lookalike", value=assessment.matched_brand))
        if assessment.credential_keyword:
            features.append(SignalFeature(name="suspicious_keyword", value=assessment.credential_keyword))
        if assessment.low_cost_tld:
            features.append(SignalFeature(name="low_cost_tld", value=assessment.low_cost_tld))
        features.append(SignalFeature(name="subdomain_depth", value=str(assessment.subdomain_depth)))

        # `confidence=None`: this is a rule set, and a rule set has no calibrated
        # notion of how likely it is to be right. Reporting a number here would
        # be the single most misleading thing this detector could do.
        return SemanticSignal(score=assessment.score, confidence=None, features=features)
