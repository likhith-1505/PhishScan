"""PhishTank adapter.

Expected input: a local CSV export of PhishTank's `verified_online.csv`
feed (or an equivalent subset), with at least these columns:

    phish_id, url, submission_time

`verified`, `verification_time`, `online`, and `target` are read if present
but not required. PhishTank's feed is **phishing-only** — every row it
contains is, by construction, a verified phishing report. There is no
legitimate-example column, and none is invented here: `raw_label` is always
`"phishing"` for a PhishTank row. A real training run needs a separate
source of legitimate examples (see `adapters/generic_csv.py` and
`ml/dataset/__init__.py`'s "supported sources" note — this is a genuine gap
in the three sources this milestone's spec named, not an oversight).

`submission_time` becomes each sample's `observed_at`
(`TemporalConfidence.SOURCE_TIMESTAMP`) — PhishTank does timestamp
individual reports, unlike OpenPhish's free feed.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from ml.dataset.adapters.base import DatasetProvider, DatasetSourceConfig
from ml.dataset.adapters.csv_common import parse_timestamp, read_csv_rows
from ml.dataset.errors import DatasetError, DatasetErrorCode
from ml.dataset.types import RawSample

_REQUIRED_COLUMNS = {"phish_id", "url", "submission_time"}


@dataclass(frozen=True)
class PhishTankAdapter(DatasetProvider):
    name: str = "phishtank"
    config: DatasetSourceConfig = DatasetSourceConfig()

    def load(self) -> list[RawSample]:
        if not self.config.enabled or self.config.path is None:
            raise DatasetError(DatasetErrorCode.SOURCE_NOT_CONFIGURED, "phishtank source is not enabled/configured")

        rows = read_csv_rows(self.config.path, source=self.name)
        collected_at = datetime.now(UTC)
        samples: list[RawSample] = []
        for row in rows:
            if not _REQUIRED_COLUMNS.issubset(row.keys()):
                missing = _REQUIRED_COLUMNS - row.keys()
                raise DatasetError(
                    DatasetErrorCode.UNSUPPORTED_SOURCE_FORMAT,
                    f"phishtank CSV is missing required column(s) {sorted(missing)} — expected at least {sorted(_REQUIRED_COLUMNS)}",
                )
            url = row["url"].strip()
            if not url:
                continue
            samples.append(
                RawSample(
                    source=self.name,
                    source_id=row.get("phish_id") or None,
                    raw_url=url,
                    raw_label="phishing",
                    observed_at=parse_timestamp(row.get("submission_time")),
                    collected_at=collected_at,
                )
            )
        return samples
