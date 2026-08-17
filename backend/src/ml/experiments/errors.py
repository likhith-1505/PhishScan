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
    evaluated. Indicates a bug in the comparison layer itself, not a data
    problem to route around."""

    CONFIG_MISMATCH = "config_mismatch"


class ComparisonError(Exception):
    def __init__(self, code: ComparisonErrorCode, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message

    def __str__(self) -> str:
        return f"[{self.code}] {self.message}"
