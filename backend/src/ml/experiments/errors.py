"""Structured errors for the graph-vs-semantic comparison experiment.

Mirrors the pattern already established for every other `ml/` package —
`ml/graphsage/errors.py`, `ml/dataset/errors.py`, `ml/semantic/errors.py` —
a small enum of stable, machine-readable codes rather than ad hoc exception
messages.
"""

from __future__ import annotations

from enum import StrEnum


class ComparisonErrorCode(StrEnum):
    NO_SAMPLES = "no_samples"
    """A stage that requires at least one sample received none — e.g. every
    dataset source disabled, or a split with an empty partition."""

    EMPTY_SPLIT = "empty_split"
    """The shared train or validation split is empty — neither model can
    be trained/thresholded without one."""

    ALIGNMENT_MISMATCH = "alignment_mismatch"
    """A `ModalityComparisonDataset` invariant was violated — e.g. a
    prediction row referencing a `sample_id` neither modality actually
    evaluated, a coverage accounting total that doesn't balance, or a
    per-id join that found fewer distinct ids than rows. Indicates a bug in
    the comparison layer itself, not a data problem to route around."""

    DUPLICATE_SAMPLE_ID = "duplicate_sample_id"
    """Two or more `NormalizedSample`s share a `sample_id`. Sample identity
    is the seam the whole graph/semantic comparison is joined on (see
    `alignment.py`); a collision silently collapses two distinct samples
    into one in every id-keyed structure downstream, so it is rejected at
    the door rather than repaired."""

    ARTIFACT_COLLISION = "artifact_collision"
    """The target experiment artifact directory already exists and is not
    empty. Writing into it would interleave this run's artifacts with a
    previous run's (a stale `metrics.json` left next to fresh predictions,
    a checkpoint from a different config, ...). Refused unless the caller
    explicitly opts into overwriting — see
    `ml.experiments.artifacts.write_comparison_artifacts`."""

    CONFIG_MISMATCH = "config_mismatch"


class ComparisonError(Exception):
    def __init__(self, code: ComparisonErrorCode, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message

    def __str__(self) -> str:
        return f"[{self.code}] {self.message}"
