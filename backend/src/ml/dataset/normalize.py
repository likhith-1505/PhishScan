"""Turns a `RawSample` into a `NormalizedSample` using the *production* URL
normalization rules — never a second, parallel implementation.

`services.investigation.url_normalization.normalize_url` is the same
function `POST /investigations` calls on every real request. Reusing it here
is what guarantees a training sample's `target_domain` is computed exactly
the way a live investigation's `subject_node_id` would be — see
`domain.infrastructure.canonicalize.canonical_domain`, which both this
module and `services.graph.builder` call for the same reason.

A deliberate, narrow exception to `ml/`'s usual isolation rule: `ml/graphsage/`
(the representation-learning core) still never imports `providers/`,
`services/enrichment/`, or `services/investigation/` — see that package's
`__init__.py`. `ml/dataset/` is a different layer, whose entire job is
turning real-world URLs into graph samples, and the milestone spec that
introduced it is explicit that reusing the production normalizer (rather
than re-implementing it) is required, not optional. `normalize_url` is a
pure, side-effect-free string function — no I/O, no provider, no network —
so importing it here doesn't pull any of `services/investigation/`'s
runtime dependencies (the orchestrator, the repositories, ...) along with
it, and `ml/graphsage/` itself never imports this module or anything from
`services/`.
"""

from __future__ import annotations

import hashlib
from datetime import datetime

from domain.errors import InvalidUrlError
from domain.infrastructure.canonicalize import canonical_domain
from ml.dataset.errors import DatasetError, DatasetErrorCode
from ml.dataset.labels import normalize_label
from ml.dataset.types import NormalizedSample, RawSample, TemporalConfidence
from services.investigation.url_normalization import normalize_url

__all__ = ["normalize_sample", "normalize_samples", "normalize_url"]


def _derive_sample_id(source: str, source_id: str | None, canonical_url: str, reference_time: datetime) -> str:
    """Deterministic across repeated runs over the same input — never a
    random UUID. Prefers the source's own record ID when available (most
    stable); falls back to hashing the canonical URL + reference time
    together so two distinct observations of the same URL at different
    times still get distinct sample IDs (see `dedup.py` for why that
    matters — a domain observed at multiple times is multiple legitimate
    samples, not duplicates).
    """
    key = source_id if source_id else f"{canonical_url}|{reference_time.isoformat()}"
    digest = hashlib.sha256(f"{source}|{key}".encode()).hexdigest()[:16]
    return f"{source}-{digest}"


def normalize_sample(raw: RawSample) -> NormalizedSample:
    """Raises `DatasetError(UNPARSEABLE_RECORD)` for a URL that fails
    production validation, or a label this pipeline doesn't recognize —
    never silently drops or coerces either. Callers preparing a dataset
    should catch this per-record and count/report failures rather than let
    one bad row abort the whole load; see `adapters/base.py`.
    """
    try:
        normalized_url = normalize_url(raw.raw_url)
    except InvalidUrlError as exc:
        raise DatasetError(
            DatasetErrorCode.UNPARSEABLE_RECORD,
            f"source '{raw.source}' record {raw.source_id!r} has an invalid URL {raw.raw_url!r}: {exc}",
        ) from exc

    label = normalize_label(raw.raw_label, source=raw.source)

    if raw.observed_at is not None:
        reference_time = raw.observed_at
        confidence = TemporalConfidence.SOURCE_TIMESTAMP
    else:
        # See TemporalConfidence.COLLECTION_TIME's docstring — this is a
        # documented fallback, not a claim that `collected_at` means
        # anything about when the URL was actually observed as
        # phishing/legitimate.
        reference_time = raw.collected_at
        confidence = TemporalConfidence.COLLECTION_TIME

    target_domain = canonical_domain(normalized_url.hostname)
    sample_id = _derive_sample_id(raw.source, raw.source_id, normalized_url.canonical, reference_time)

    return NormalizedSample(
        sample_id=sample_id,
        source=raw.source,
        source_id=raw.source_id,
        normalized_url=normalized_url,
        target_domain=target_domain,
        label=label,
        reference_time=reference_time,
        reference_time_confidence=confidence,
        observed_at=raw.observed_at,
        collected_at=raw.collected_at,
    )


def normalize_samples(raw_samples: list[RawSample]) -> tuple[list[NormalizedSample], list[DatasetError]]:
    """Normalize a batch, collecting per-record failures instead of aborting
    on the first one. Returns `(normalized, errors)` — callers decide how
    loudly to report `errors` (`adapters/base.py`'s loaders log a summary
    count; nothing here raises for a partial failure)."""
    normalized: list[NormalizedSample] = []
    errors: list[DatasetError] = []
    for raw in raw_samples:
        try:
            normalized.append(normalize_sample(raw))
        except DatasetError as exc:
            errors.append(exc)
    return normalized, errors
