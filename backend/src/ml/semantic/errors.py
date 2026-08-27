"""Structured errors for the semantic URL pipeline.

Mirrors the pattern already established for `ml/graphsage/errors.py` and
`ml/dataset/errors.py` — a small enum of stable, machine-readable codes
rather than ad hoc exception messages. A separate class from
`GraphSAGEError`, deliberately: this package is architecturally independent
from `ml.graphsage` (see `ml/semantic/__init__.py`), and sharing an
exception type would be a small but real coupling between the two branches.
"""

from __future__ import annotations

from enum import StrEnum


class SemanticErrorCode(StrEnum):
    EMPTY_INPUT = "empty_input"
    """An empty batch/sample list was given somewhere a nonempty one is required."""

    INVALID_CHECKPOINT = "invalid_checkpoint"
    CONFIG_MISMATCH = "config_mismatch"

    ARTIFACT_COLLISION = "artifact_collision"
    """The target experiment artifact directory already exists and is not
    empty. Writing into it would interleave this run's artifacts with a
    previous run's; refused unless the caller explicitly opts into
    overwriting. See `ml.semantic.artifacts.write_semantic_experiment_artifacts`."""


class SemanticError(Exception):
    def __init__(self, code: SemanticErrorCode, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message

    def __str__(self) -> str:
        return f"[{self.code}] {self.message}"
