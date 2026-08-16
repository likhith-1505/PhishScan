"""The dataset pipeline's own domain objects.

Deliberately separate from, and never duplicating, `domain.infrastructure`
(the product graph model) or `domain.investigation.url` (the production URL
model) — this module composes those, it doesn't reinvent them:

    Raw Dataset
        -> DatasetProvider.load()      (adapters/) -> RawSample
        -> normalize.normalize_sample() (normalize.py) -> NormalizedSample
        -> TemporalSampleBuilder.build() (temporal.py) -> GraphSample
        -> GraphSAGE training            (ml/graphsage/)

`RawSample` is source-shaped (whatever a CSV row or feed line looked like).
`NormalizedSample` is the same record after going through the *production*
`services.investigation.url_normalization.normalize_url` — never a second,
parallel normalization implementation — plus canonical label mapping.
`GraphSample` is a `NormalizedSample` with an `InfrastructureGraph` attached,
ready for `ml.graphsage`'s feature encoder. See `ml/dataset/__init__.py` for
the full pipeline diagram and this package's scope boundary.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from domain.infrastructure.models import InfrastructureGraph
from domain.investigation.url import NormalizedUrl
from ml.dataset.labels import Label


class TemporalConfidence(StrEnum):
    """Where a sample's `reference_time` actually came from — the answer to
    section 24/7's "do not conflate observed_at/retrieved_at/reference_time,
    and do not use today's time for a historical observation" requirement.

    Every `NormalizedSample`/`GraphSample` carries this explicitly rather
    than silently defaulting to "now" for a source with no timestamp, so
    every downstream consumer (the temporal splitter, in particular) can
    make an informed, auditable decision about which samples are fit for a
    rigorous temporal evaluation.
    """

    SOURCE_TIMESTAMP = "source_timestamp"
    """`reference_time` came from a timestamp the source itself recorded for
    this specific record (e.g. PhishTank's `submission_time`) — the only
    confidence level a rigorous temporal split should rely on."""

    COLLECTION_TIME = "collection_time"
    """The source recorded no per-record timestamp (OpenPhish's free feed,
    notably); `reference_time` falls back to when this pipeline run loaded
    the record. This is NOT when the sample was actually observed as
    phishing/legitimate — it's an artifact of when someone happened to run
    the dataset loader. Samples at this confidence level must never be
    presented as supporting rigorous historical evaluation; see
    `splits.py`'s default behaviour, which excludes them unless a caller
    opts in explicitly and loudly."""


@dataclass(frozen=True)
class RawSample:
    """One record exactly as a `DatasetProvider` read it — before URL
    normalization, before label canonicalization. See `adapters/base.py`."""

    source: str
    source_id: str | None
    raw_url: str
    raw_label: str
    observed_at: datetime | None
    """The source's own timestamp for this record, if it has one — e.g.
    PhishTank's `submission_time`. `None` when the source doesn't provide
    per-record timestamps at all (see `TemporalConfidence.COLLECTION_TIME`)."""
    collected_at: datetime
    """When *this pipeline run* read the record — always known, always set
    by the adapter at load time. Never used as a stand-in for `observed_at`
    without the resulting sample being marked `COLLECTION_TIME`."""


@dataclass(frozen=True)
class NormalizedSample:
    """A `RawSample` after production URL normalization and canonical
    label mapping — still graph-free."""

    sample_id: str
    """Deterministic, derived from `(source, source_id or normalized_url.canonical, observed_at or collected_at)`
    — see `normalize.py::_derive_sample_id`. Stable across repeated runs of
    the same adapter over the same input, so re-running dataset preparation
    never silently produces a different sample identity."""
    source: str
    source_id: str | None
    normalized_url: NormalizedUrl
    target_domain: str
    """The canonical domain — `domain.infrastructure.canonicalize.canonical_domain(normalized_url.hostname)`
    — exactly the value `services.graph.builder.subject_node_id` would use,
    so a `GraphSample` built from this always has a matching target node."""
    label: Label
    reference_time: datetime
    reference_time_confidence: TemporalConfidence
    observed_at: datetime | None
    collected_at: datetime


@dataclass(frozen=True)
class GraphSample:
    """One fully-built training sample: a `NormalizedSample` plus the
    infrastructure graph a `GraphProvider` produced for it (see
    `graph_provider.py`). This is what `ml.graphsage.training` and the
    supervised classifier actually consume.
    """

    sample_id: str
    target_domain: str
    reference_time: datetime
    reference_time_confidence: TemporalConfidence
    label: Label
    graph: InfrastructureGraph
    source: str
    source_id: str | None
