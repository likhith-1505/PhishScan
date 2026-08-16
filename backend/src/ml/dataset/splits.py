"""Chronological train/validation/test splitting — the primary evaluation
split shared by *every* modality this project trains (the graph branch and
the semantic URL branch alike; see `ml/dataset/__init__.py`). A random
split is explicitly *not* used as the headline result, per the milestones
that introduced this module.

Two half-open boundaries partition `reference_time` into three windows:

    reference_time <= train_end                         -> TRAIN
    train_end      <  reference_time <= validation_end   -> VALIDATION
    validation_end <  reference_time                     -> TEST

Boundaries are half-open specifically so no sample's `reference_time` can
land in two partitions at once — the split is a partition of the timeline
by construction, not by post-hoc deduplication.

GENERIC OVER SAMPLE TYPE
==========================
`chronological_split` is generic over any sample type that has
`reference_time`, `reference_time_confidence`, and `label` —
`TemporalLabeledSample` below, a structural `Protocol`, not a base class
either sample type needs to inherit from. Both `GraphSample`
(`ml/dataset/types.py`, used by the graph branch — carries an
`InfrastructureGraph`) and `NormalizedSample` (same module, used by the
semantic URL branch — carries no graph at all) satisfy it as-is. This is
what lets the graph and semantic experiments share *one* split
implementation and produce genuinely comparable train/validation/test
partitions from the same boundaries, rather than each modality
re-implementing (and risking silently diverging from) the same chronological
logic. See `ml/semantic/experiment.py` for the semantic branch's use of
this same function.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol, runtime_checkable

from ml.dataset.errors import DatasetError, DatasetErrorCode
from ml.dataset.labels import Label
from ml.dataset.types import TemporalConfidence


class SplitName(StrEnum):
    TRAIN = "train"
    VALIDATION = "validation"
    TEST = "test"


@runtime_checkable
class TemporalLabeledSample(Protocol):
    """Declared with `@property` (read-only), not plain attributes,
    specifically so frozen dataclasses — `GraphSample` and `NormalizedSample`
    both are — satisfy it: mypy treats a frozen dataclass field as a
    read-only attribute, which only matches a Protocol member declared the
    same way, not a plain (implicitly settable) one.
    """

    @property
    def reference_time(self) -> datetime: ...
    @property
    def reference_time_confidence(self) -> TemporalConfidence: ...
    @property
    def label(self) -> Label: ...


@dataclass(frozen=True)
class TemporalSplitConfig:
    train_end: datetime
    validation_end: datetime
    include_collection_time_samples: bool = False
    """Whether to include samples whose `reference_time` is a
    `TemporalConfidence.COLLECTION_TIME` fallback (no real source
    timestamp — see `types.py`) in the primary temporal split. Default
    `False`: those samples' apparent position on the timeline reflects when
    a dataset-loading run happened to execute, not when the underlying URL
    was actually observed, so including them in a *chronological* split
    would be dressing up an arbitrary ordering as a temporal one. They are
    still counted and reported (`SplitSummary.excluded_low_confidence_count`),
    never silently dropped without a trace.
    """

    def __post_init__(self) -> None:
        if not self.train_end < self.validation_end:
            raise DatasetError(
                DatasetErrorCode.INVALID_SPLIT_BOUNDARY,
                f"train_end ({self.train_end}) must be strictly before validation_end ({self.validation_end})",
            )


@dataclass(frozen=True)
class SplitPartitionSummary:
    count: int
    phishing_count: int
    legitimate_count: int
    earliest_reference_time: datetime | None
    latest_reference_time: datetime | None


@dataclass(frozen=True)
class SplitSummary:
    boundaries: TemporalSplitConfig
    train: SplitPartitionSummary
    validation: SplitPartitionSummary
    test: SplitPartitionSummary
    excluded_low_confidence_count: int


@dataclass(frozen=True)
class SplitAssignment[SampleT: TemporalLabeledSample]:
    train: list[SampleT]
    validation: list[SampleT]
    test: list[SampleT]
    summary: SplitSummary


def _summarize[SampleT: TemporalLabeledSample](samples: list[SampleT]) -> SplitPartitionSummary:
    if not samples:
        return SplitPartitionSummary(0, 0, 0, None, None)
    times = [s.reference_time for s in samples]
    return SplitPartitionSummary(
        count=len(samples),
        phishing_count=sum(1 for s in samples if s.label is Label.PHISHING),
        legitimate_count=sum(1 for s in samples if s.label is Label.LEGITIMATE),
        earliest_reference_time=min(times),
        latest_reference_time=max(times),
    )


def chronological_split[SampleT: TemporalLabeledSample](
    samples: list[SampleT], config: TemporalSplitConfig
) -> SplitAssignment[SampleT]:
    """Partition `samples` by `reference_time` per `config`'s boundaries.

    Does not shuffle, does not balance classes across partitions, and does
    not deduplicate infrastructure across them — see `overlap.py` for
    measuring (not removing) cross-split infrastructure overlap separately.
    """
    eligible = [
        s for s in samples if config.include_collection_time_samples or s.reference_time_confidence is TemporalConfidence.SOURCE_TIMESTAMP
    ]
    excluded_low_confidence_count = len(samples) - len(eligible)

    train = [s for s in eligible if s.reference_time <= config.train_end]
    validation = [s for s in eligible if config.train_end < s.reference_time <= config.validation_end]
    test = [s for s in eligible if s.reference_time > config.validation_end]

    summary = SplitSummary(
        boundaries=config,
        train=_summarize(train),
        validation=_summarize(validation),
        test=_summarize(test),
        excluded_low_confidence_count=excluded_low_confidence_count,
    )
    return SplitAssignment(train=train, validation=validation, test=test, summary=summary)


def derive_boundaries_from_distribution[SampleT: TemporalLabeledSample](
    samples: list[SampleT],
    *,
    train_fraction: float = 0.7,
    validation_fraction: float = 0.15,
    include_collection_time_samples: bool = False,
) -> TemporalSplitConfig:
    """Pick `train_end`/`validation_end` from `samples`' own
    `reference_time` distribution rather than an arbitrary fixed date — the
    boundary sits at the `train_fraction`/`(train_fraction + validation_fraction)`
    quantile of the *eligible* (see `TemporalSplitConfig.include_collection_time_samples`)
    samples' timestamps, sorted chronologically. This is the "use the actual
    dataset time coverage" approach from this milestone's spec; a caller
    with a principled fixed cutoff date (e.g. "everything before our
    detector went live") should construct `TemporalSplitConfig` directly
    instead.
    """
    if not 0 < train_fraction < 1 or not 0 < train_fraction + validation_fraction < 1:
        raise DatasetError(
            DatasetErrorCode.INVALID_SPLIT_BOUNDARY,
            f"train_fraction={train_fraction} and validation_fraction={validation_fraction} must each be in (0, 1) "
            "and sum to less than 1, leaving a nonempty test window",
        )

    eligible = [
        s for s in samples if include_collection_time_samples or s.reference_time_confidence is TemporalConfidence.SOURCE_TIMESTAMP
    ]
    if len(eligible) < 3:
        raise DatasetError(
            DatasetErrorCode.NO_SAMPLES,
            f"need at least 3 eligible (reference-timestamped) samples to derive split boundaries, got {len(eligible)}",
        )

    times = sorted(s.reference_time for s in eligible)
    train_index = min(int(len(times) * train_fraction), len(times) - 2)
    validation_index = min(max(int(len(times) * (train_fraction + validation_fraction)), train_index + 1), len(times) - 1)

    return TemporalSplitConfig(
        train_end=times[train_index],
        validation_end=times[validation_index],
        include_collection_time_samples=include_collection_time_samples,
    )
