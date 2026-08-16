"""A configurable, source-agnostic CSV adapter.

Neither PhishTank nor OpenPhish (`phishtank.py`, `openphish.py`) provide
**legitimate** examples — both are phishing-only feeds — and the UCI
dataset can't be used at all (`uci_phishing.py`). That leaves this pipeline,
as configured from the three sources this milestone's spec named, with no
source of legitimate URLs: a real training run needs one, and this adapter
is the documented, general-purpose way to add it (e.g. a curated CSV of
known-legitimate domains such as a labeled Tranco/majestic-million subset,
or any other locally-held labeled dataset) — see `ml/dataset/__init__.py`.

Expects a CSV with configurable column names (`GenericCsvColumns`) for URL,
label, an optional per-record timestamp, and an optional source-record ID.
Label values go through the normal `labels.py::normalize_label` alias
table, so both polarities ("legitimate"/"phishing" or "0"/"1", ...) work
without a source-specific adapter. This is also what backs the synthetic
fixtures used in this package's tests and the end-to-end experiment test
(`tests/ml/dataset/fixtures.py`) — a small, deterministic, checked-in CSV,
not a real dataset.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from ml.dataset.adapters.base import DatasetProvider, DatasetSourceConfig
from ml.dataset.adapters.csv_common import parse_timestamp, read_csv_rows
from ml.dataset.errors import DatasetError, DatasetErrorCode
from ml.dataset.types import RawSample


@dataclass(frozen=True)
class GenericCsvColumns:
    url: str = "url"
    label: str = "label"
    id: str | None = "id"
    observed_at: str | None = "observed_at"


@dataclass(frozen=True)
class GenericCsvAdapter(DatasetProvider):
    name: str
    config: DatasetSourceConfig = DatasetSourceConfig()
    columns: GenericCsvColumns = GenericCsvColumns()

    def load(self) -> list[RawSample]:
        if not self.config.enabled or self.config.path is None:
            raise DatasetError(DatasetErrorCode.SOURCE_NOT_CONFIGURED, f"'{self.name}' source is not enabled/configured")

        rows = read_csv_rows(self.config.path, source=self.name)
        if rows and self.columns.url not in rows[0]:
            raise DatasetError(
                DatasetErrorCode.UNSUPPORTED_SOURCE_FORMAT,
                f"'{self.name}' CSV has no '{self.columns.url}' column (configured GenericCsvColumns.url)",
            )
        collected_at = datetime.now(UTC)

        samples: list[RawSample] = []
        for row in rows:
            url = row.get(self.columns.url, "").strip()
            raw_label = row.get(self.columns.label, "").strip()
            if not url or not raw_label:
                continue
            observed_at = parse_timestamp(row.get(self.columns.observed_at)) if self.columns.observed_at else None
            source_id = (row.get(self.columns.id, "").strip() or None) if self.columns.id else None
            samples.append(
                RawSample(
                    source=self.name,
                    source_id=source_id,
                    raw_url=url,
                    raw_label=raw_label,
                    observed_at=observed_at,
                    collected_at=collected_at,
                )
            )
        return samples
