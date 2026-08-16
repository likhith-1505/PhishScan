"""One `DatasetProvider` implementation per data source — see `base.py`."""

from __future__ import annotations

from ml.dataset.adapters.base import DatasetProvider, DatasetSourceConfig
from ml.dataset.adapters.generic_csv import GenericCsvAdapter, GenericCsvColumns
from ml.dataset.adapters.openphish import OpenPhishAdapter
from ml.dataset.adapters.phishtank import PhishTankAdapter
from ml.dataset.adapters.uci_phishing import UciPhishingAdapter

__all__ = [
    "DatasetProvider",
    "DatasetSourceConfig",
    "GenericCsvAdapter",
    "GenericCsvColumns",
    "OpenPhishAdapter",
    "PhishTankAdapter",
    "UciPhishingAdapter",
]
