"""UCI "Phishing Websites" dataset adapter — deliberately unsupported.

This project's dataset sources were originally scoped to include the UCI
Phishing Websites dataset (Mohammad, Thabtah & McCluskey; UCI ML Repository
ID 327) alongside PhishTank and OpenPhish. On inspection, that dataset is
**structurally incompatible** with this pipeline, not just inconvenient:

- It ships **pre-extracted numeric/categorical features** per record
  (`having_IP_Address`, `URL_Length`, `Shortining_Service`, `SSLfinal_State`,
  `age_of_domain`, ... roughly 30 columns, encoded as -1/0/1) and a `Result`
  label column — never the raw URL string a record came from.
- It carries **no timestamp** of any kind, per-record or otherwise.

Both of those are load-bearing for this pipeline, not incidental: without a
raw URL there is no hostname to run `normalize_url`/`canonical_domain` on
and therefore no target-domain node to build an `InfrastructureGraph`
around; without a timestamp there is no `reference_time` to construct
`graph_at_time(T)` from, and this dataset's own already-extracted features
(e.g. `age_of_domain`) can't be recomputed at an arbitrary historical T
either, since the raw evidence they were derived from isn't included. There
is no honest way to bolt a URL or a timestamp onto a UCI row after the fact
— both would have to be fabricated, which this project does not do (see
`ml/dataset/__init__.py` and `backend/README.md`'s "dataset architecture"
section).

This adapter exists anyway — as a documented, structural refusal rather
than a silent gap — so a caller who enables it gets a clear, specific error
explaining why, instead of `phishtank`/`openphish`'s "not configured"
message or (worse) a confusing crash three stages deeper in the pipeline.
`load()` always raises `DatasetError(UNSUPPORTED_SOURCE_FORMAT)`, regardless
of configuration. If a future URL-bearing, timestamped variant of this
dataset becomes available, a real adapter can replace this one; nothing
elsewhere in the pipeline depends on this specific class.
"""

from __future__ import annotations

from dataclasses import dataclass

from ml.dataset.adapters.base import DatasetProvider, DatasetSourceConfig
from ml.dataset.errors import DatasetError, DatasetErrorCode
from ml.dataset.types import RawSample


@dataclass(frozen=True)
class UciPhishingAdapter(DatasetProvider):
    name: str = "uci_phishing"
    config: DatasetSourceConfig = DatasetSourceConfig()

    def load(self) -> list[RawSample]:
        raise DatasetError(
            DatasetErrorCode.UNSUPPORTED_SOURCE_FORMAT,
            "the UCI Phishing Websites dataset ships pre-extracted features, not raw URLs or timestamps, "
            "and cannot feed a URL-normalization + temporal-graph pipeline — see this module's docstring "
            "for the full explanation. It is not usable as a source for this project, by design, not by "
            "missing configuration.",
        )
