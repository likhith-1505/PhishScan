"""OpenPhish adapter.

Expected input: a local copy of OpenPhish's free feed — plain text, one URL
per line, no header, no per-record metadata of any kind. That's a genuine
limitation this adapter cannot work around: the free feed carries **no
timestamp**, so every sample it produces gets
`TemporalConfidence.COLLECTION_TIME` (`reference_time` = whenever this
adapter's `load()` ran), never `SOURCE_TIMESTAMP`. Callers that need a
rigorous temporal split should treat OpenPhish-sourced samples accordingly
— see `splits.py`, which excludes `COLLECTION_TIME` samples from the
primary temporal split by default.

Like PhishTank, OpenPhish's feed is phishing-only — `raw_label` is always
`"phishing"`. OpenPhish's paid feed does include timestamps and additional
metadata; this adapter targets the free feed format specifically since
that's what's actually usable without a paid subscription, and documents
the gap rather than assuming richer data is available.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from ml.dataset.adapters.base import DatasetProvider, DatasetSourceConfig
from ml.dataset.adapters.csv_common import read_lines
from ml.dataset.errors import DatasetError, DatasetErrorCode
from ml.dataset.types import RawSample


@dataclass(frozen=True)
class OpenPhishAdapter(DatasetProvider):
    name: str = "openphish"
    config: DatasetSourceConfig = DatasetSourceConfig()

    def load(self) -> list[RawSample]:
        if not self.config.enabled or self.config.path is None:
            raise DatasetError(DatasetErrorCode.SOURCE_NOT_CONFIGURED, "openphish source is not enabled/configured")

        lines = read_lines(self.config.path, source=self.name)
        collected_at = datetime.now(UTC)
        return [
            RawSample(
                source=self.name,
                source_id=None,
                raw_url=url,
                raw_label="phishing",
                observed_at=None,
                collected_at=collected_at,
            )
            for url in lines
        ]
