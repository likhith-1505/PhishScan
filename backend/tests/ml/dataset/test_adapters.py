from __future__ import annotations

from pathlib import Path

import pytest

from ml.dataset.adapters.base import DatasetSourceConfig
from ml.dataset.adapters.generic_csv import GenericCsvAdapter, GenericCsvColumns
from ml.dataset.adapters.openphish import OpenPhishAdapter
from ml.dataset.adapters.phishtank import PhishTankAdapter
from ml.dataset.adapters.uci_phishing import UciPhishingAdapter
from ml.dataset.errors import DatasetError, DatasetErrorCode


class TestPhishTankAdapter:
    def test_not_configured_raises(self) -> None:
        adapter = PhishTankAdapter()
        with pytest.raises(DatasetError) as excinfo:
            adapter.load()
        assert excinfo.value.code is DatasetErrorCode.SOURCE_NOT_CONFIGURED

    def test_loads_a_minimal_csv(self, tmp_path: Path) -> None:
        csv_path = tmp_path / "verified_online.csv"
        csv_path.write_text(
            "phish_id,url,submission_time\n"
            "1,https://bad.example/login,2024-03-01T00:00:00+00:00\n"
            "2,https://other-bad.example/,2024-04-01T00:00:00+00:00\n"
        )
        adapter = PhishTankAdapter(config=DatasetSourceConfig(enabled=True, path=csv_path))
        samples = adapter.load()
        assert len(samples) == 2
        assert all(s.raw_label == "phishing" for s in samples)
        assert samples[0].observed_at is not None
        assert samples[0].source == "phishtank"

    def test_missing_required_column_raises_unsupported_format(self, tmp_path: Path) -> None:
        csv_path = tmp_path / "bad.csv"
        csv_path.write_text("url\nhttps://bad.example\n")
        adapter = PhishTankAdapter(config=DatasetSourceConfig(enabled=True, path=csv_path))
        with pytest.raises(DatasetError) as excinfo:
            adapter.load()
        assert excinfo.value.code is DatasetErrorCode.UNSUPPORTED_SOURCE_FORMAT

    def test_missing_file_raises_source_not_configured(self, tmp_path: Path) -> None:
        adapter = PhishTankAdapter(config=DatasetSourceConfig(enabled=True, path=tmp_path / "missing.csv"))
        with pytest.raises(DatasetError) as excinfo:
            adapter.load()
        assert excinfo.value.code is DatasetErrorCode.SOURCE_NOT_CONFIGURED


class TestOpenPhishAdapter:
    def test_not_configured_raises(self) -> None:
        with pytest.raises(DatasetError):
            OpenPhishAdapter().load()

    def test_loads_a_plain_feed_with_no_timestamps(self, tmp_path: Path) -> None:
        feed_path = tmp_path / "feed.txt"
        feed_path.write_text("https://bad-1.example\nhttps://bad-2.example\n# a comment\n\n")
        adapter = OpenPhishAdapter(config=DatasetSourceConfig(enabled=True, path=feed_path))
        samples = adapter.load()
        assert len(samples) == 2
        assert all(s.observed_at is None for s in samples)
        assert all(s.raw_label == "phishing" for s in samples)


class TestUciPhishingAdapter:
    def test_always_raises_unsupported_source_format(self) -> None:
        """Even with a config, even if a path happened to exist — see the
        module's own docstring for why this is a structural refusal, not a
        configuration gap."""
        adapter = UciPhishingAdapter(config=DatasetSourceConfig(enabled=True, path=Path("/does/not/matter")))
        with pytest.raises(DatasetError) as excinfo:
            adapter.load()
        assert excinfo.value.code is DatasetErrorCode.UNSUPPORTED_SOURCE_FORMAT

    def test_raises_even_when_totally_unconfigured(self) -> None:
        with pytest.raises(DatasetError) as excinfo:
            UciPhishingAdapter().load()
        assert excinfo.value.code is DatasetErrorCode.UNSUPPORTED_SOURCE_FORMAT


class TestGenericCsvAdapter:
    def test_loads_legitimate_and_phishing_rows(self, tmp_path: Path) -> None:
        csv_path = tmp_path / "legit.csv"
        csv_path.write_text(
            "id,url,label,observed_at\n"
            "1,https://good.example,legitimate,2024-01-01T00:00:00+00:00\n"
            "2,https://also-good.example,legitimate,2024-02-01T00:00:00+00:00\n"
        )
        adapter = GenericCsvAdapter(name="legit_source", config=DatasetSourceConfig(enabled=True, path=csv_path))
        samples = adapter.load()
        assert len(samples) == 2
        assert all(s.raw_label == "legitimate" for s in samples)
        assert samples[0].observed_at is not None

    def test_custom_column_mapping(self, tmp_path: Path) -> None:
        csv_path = tmp_path / "custom.csv"
        csv_path.write_text("link,verdict\nhttps://good.example,legitimate\n")
        columns = GenericCsvColumns(url="link", label="verdict", id=None, observed_at=None)
        adapter = GenericCsvAdapter(
            name="custom_source", config=DatasetSourceConfig(enabled=True, path=csv_path), columns=columns
        )
        samples = adapter.load()
        assert len(samples) == 1
        assert samples[0].raw_url == "https://good.example"
        assert samples[0].observed_at is None

    def test_rows_missing_url_or_label_are_skipped(self, tmp_path: Path) -> None:
        csv_path = tmp_path / "sparse.csv"
        csv_path.write_text("id,url,label\n1,https://good.example,legitimate\n2,,legitimate\n3,https://x.example,\n")
        adapter = GenericCsvAdapter(name="sparse_source", config=DatasetSourceConfig(enabled=True, path=csv_path))
        samples = adapter.load()
        assert len(samples) == 1

    def test_not_configured_raises(self) -> None:
        with pytest.raises(DatasetError) as excinfo:
            GenericCsvAdapter(name="unset").load()
        assert excinfo.value.code is DatasetErrorCode.SOURCE_NOT_CONFIGURED
