"""Deterministic seeding for mock data.

Every mock provider and detector in this build derives its fabricated
values from `rng_for(hostname)` rather than calling `random` directly, so
investigating the same domain twice always produces the same result —
useful for tests, demos, and screenshots, and it mirrors the frontend's own
deterministic mock generator (`mocks/investigations.ts`, `hashString`).
"""

from __future__ import annotations

import hashlib
import random


def seed_for(key: str) -> int:
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
    return int(digest[:8], 16)


def rng_for(key: str) -> random.Random:
    return random.Random(seed_for(key))
