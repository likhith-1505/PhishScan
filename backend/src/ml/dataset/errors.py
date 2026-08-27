"""Structured errors for the dataset/training pipeline.

Mirrors the pattern already established for enrichment providers
(`providers/errors.py`) and the GraphSAGE package itself
(`ml/graphsage/errors.py`): a small enum of stable, machine-readable codes
rather than ad hoc exception messages.
"""

from __future__ import annotations

from enum import StrEnum


class DatasetErrorCode(StrEnum):
    SOURCE_NOT_CONFIGURED = "source_not_configured"
    """A `DatasetProvider` was asked to `load()` but has no input configured
    (no local file path given, no source enabled) — see `adapters/base.py`.
    Never triggers an automatic download; see that module's docstring."""

    UNPARSEABLE_RECORD = "unparseable_record"
    """A raw record from a source couldn't be turned into a `RawSample` —
    e.g. a CSV row missing a required column."""

    UNSUPPORTED_SOURCE_FORMAT = "unsupported_source_format"
    """The source's actual data shape can't support what this pipeline
    needs (see `adapters/uci_phishing.py` for the concrete case: the
    classic UCI Phishing Websites dataset ships pre-extracted numeric
    features, not raw URLs or timestamps, so it cannot feed a
    URL-normalization + temporal-graph pipeline at all)."""

    NO_SAMPLES = "no_samples"
    """A pipeline stage that requires at least one sample received none —
    e.g. an empty split, or every source disabled."""

    INVALID_SPLIT_BOUNDARY = "invalid_split_boundary"
    """Split boundaries are out of order, or don't cover the requested
    sample set the way the caller intended — see `splits.py`."""

    TARGET_NOT_IN_GRAPH = "target_not_in_graph"
    """A `GraphSample`'s `graph` doesn't contain a node for its own
    `target_domain` — a `GraphSample` should never exist in this state,
    so this indicates a bug in whatever constructed it."""

    ARTIFACT_COLLISION = "artifact_collision"
    """The target experiment artifact directory already exists and is not
    empty. Writing into it would interleave this run's artifacts with a
    previous run's; refused unless the caller explicitly opts into
    overwriting. See `ml.dataset.artifacts.write_experiment_artifacts`."""


class DatasetError(Exception):
    def __init__(self, code: DatasetErrorCode, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message

    def __str__(self) -> str:
        return f"[{self.code}] {self.message}"
