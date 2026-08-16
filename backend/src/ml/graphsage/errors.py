"""Structured errors for the GraphSAGE pipeline.

Mirrors the pattern already established for enrichment providers (see
`providers/errors.py`): a small enum of stable, machine-readable codes
rather than ad hoc exception messages.
"""

from __future__ import annotations

from enum import StrEnum


class GraphSAGEErrorCode(StrEnum):
    EMPTY_GRAPH = "empty_graph"
    TARGET_NOT_IN_GRAPH = "target_not_in_graph"
    INVALID_CHECKPOINT = "invalid_checkpoint"
    CONFIG_MISMATCH = "config_mismatch"


class GraphSAGEError(Exception):
    """Raised for a malformed input or checkpoint — never for "the model
    doesn't know this domain" (that's the entire point of an inductive
    model; see `inference.py`'s cold-start handling)."""

    def __init__(self, code: GraphSAGEErrorCode, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message

    def __str__(self) -> str:
        return f"[{self.code}] {self.message}"
