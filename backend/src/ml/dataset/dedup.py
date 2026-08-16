"""Deduplication for a batch of `NormalizedSample`s.

The unit of deduplication is a real design decision, not an implementation
detail — see `DedupUnit`'s docstring for what each option means and why.
The default, `CANONICAL_URL`, deliberately does **not** collapse a domain
observed at multiple distinct times into one row: a domain seen twice, a
year apart, is two legitimate temporal observations (a domain can be
registered, sit quietly, then be repurposed for phishing — or vice versa),
and silently discarding one would throw away exactly the kind of signal a
temporal evaluation exists to use. Only an exact repeat — the same
(canonical URL, reference time) pair, byte for byte — is treated as a true
duplicate.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from enum import StrEnum

from ml.dataset.types import NormalizedSample


class DedupUnit(StrEnum):
    EXACT_URL = "exact_url"
    """Two records are duplicates only if their *original*, un-normalized
    URL strings are identical. The narrowest option — "https://a.com" and
    "https://a.com/" are kept as distinct."""

    CANONICAL_URL = "canonical_url"
    """Two records are duplicates only if they share both a canonical URL
    (`NormalizedUrl.canonical`) *and* a `reference_time` — this is the
    default (see module docstring): it collapses true repeats (the same
    source re-listing the same URL at the same recorded time, or two
    sources reporting the literal same observation) without collapsing
    genuinely distinct temporal observations of the same domain."""

    DOMAIN = "domain"
    """Two records are duplicates if they share a `target_domain`,
    regardless of path/query or reference time — the coarsest option. This
    throws away multiple temporal observations of the same domain by
    design; only use it for a use case that genuinely wants one row per
    domain (e.g. a quick sanity check), not for the primary temporal
    dataset."""


@dataclass(frozen=True)
class DedupResult:
    kept: list[NormalizedSample]
    removed_count: int
    unit: DedupUnit


def _key_for(sample: NormalizedSample, unit: DedupUnit) -> tuple[str, ...]:
    if unit is DedupUnit.EXACT_URL:
        return (sample.normalized_url.original,)
    if unit is DedupUnit.CANONICAL_URL:
        return (sample.normalized_url.canonical, sample.reference_time.isoformat())
    return (sample.target_domain,)


def deduplicate(samples: list[NormalizedSample], *, unit: DedupUnit = DedupUnit.CANONICAL_URL) -> DedupResult:
    """First-observation-wins: when multiple records share a key, the one
    earliest in `samples` (which callers should pass in a stable,
    meaningful order — typically source-load order) is kept. Deterministic:
    never depends on set/dict iteration order for anything other than
    dedup-key membership.
    """
    seen: Counter[tuple[str, ...]] = Counter()
    kept: list[NormalizedSample] = []
    for sample in samples:
        key = _key_for(sample, unit)
        seen[key] += 1
        if seen[key] == 1:
            kept.append(sample)

    removed_count = len(samples) - len(kept)
    return DedupResult(kept=kept, removed_count=removed_count, unit=unit)
