"""The semantic-model boundary: reads URL structure, nothing else.

`MockSemanticDetector` fabricates a plausible score from the same
deterministic domain profile every other mock component uses — it is not a
trained model and must never be presented as one. A real implementation
(a small classifier over lexical/structural features) can replace it
without the orchestrator changing at all.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from domain.investigation.url import NormalizedUrl
from domain.models.detection import SemanticSignal, SignalFeature
from mocks.profile import build_domain_profile


class SemanticDetector(ABC):
    @abstractmethod
    async def predict(self, url: NormalizedUrl) -> SemanticSignal:
        """Score `url`'s lexical/structural properties, independent of any infrastructure data."""
        raise NotImplementedError


class MockSemanticDetector(SemanticDetector):
    async def predict(self, url: NormalizedUrl) -> SemanticSignal:
        profile = build_domain_profile(url.hostname)
        score = max(0.0, min(100.0, profile.base_score + (profile.seed % 21) - 10))
        confidence = min(97.0, 60 + (profile.seed % 35))

        features: list[SignalFeature] = []
        if profile.has_brand_lookalike and profile.matched_brand:
            features.append(SignalFeature(name="brand_lookalike", value=profile.matched_brand))
        if profile.has_suspicious_keyword:
            features.append(SignalFeature(name="suspicious_keyword", value="true"))
        if profile.uses_free_tld:
            tld = "." + url.hostname.rsplit(".", 1)[-1]
            features.append(SignalFeature(name="low_cost_tld", value=tld))
        features.append(SignalFeature(name="subdomain_depth", value=str(url.hostname.count("."))))

        return SemanticSignal(score=score, confidence=confidence, features=features)
