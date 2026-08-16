"""The dataset source boundary.

Mirrors `providers/*/interface.py`: an abstract interface plus one
implementation per source, so the rest of the pipeline (`normalize.py`,
`dedup.py`, `temporal.py`, ...) never knows or cares whether a batch of
samples came from a PhishTank CSV export, an OpenPhish feed file, or a
synthetic fixture.

**No adapter here ever downloads anything automatically.** Every adapter
reads from a local path the caller configures explicitly (`DatasetSourceConfig.path`)
— see each adapter module's own docstring for exactly what file format and
columns it expects. A source with no path configured raises
`DatasetError(SOURCE_NOT_CONFIGURED)` from `load()` rather than silently
returning an empty list (which would look identical to "the file exists and
is genuinely empty") or reaching out to the network on its own.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path

from ml.dataset.types import RawSample


@dataclass(frozen=True)
class DatasetSourceConfig:
    """What one source needs to load: a local file and whether it's enabled
    at all. `enabled=False` is how a source gets turned off without editing
    code — see `ml/dataset/config.py::DatasetPipelineConfig`."""

    enabled: bool = False
    path: Path | None = None


class DatasetProvider(ABC):
    """One dataset source. `name` is this source's stable identifier — it
    becomes `RawSample.source` and, from there, every downstream sample's
    provenance metadata (`GraphSample.source`)."""

    name: str

    @abstractmethod
    def load(self) -> list[RawSample]:
        """Read and return every record this source has, as `RawSample`s —
        raw, not yet URL-normalized or label-canonicalized (see
        `normalize.py`). Raises `DatasetError` for a source that isn't
        usable at all (not configured, wrong format); a source that's
        configured but has some malformed *rows* should skip those rows and
        keep going (see each adapter's own handling), not abort the whole
        load over one bad line.
        """
        raise NotImplementedError
