from __future__ import annotations

from ml.dataset.config import DatasetPipelineConfig


class TestDatasetPipelineConfig:
    def test_empty_config_has_every_source_disabled(self) -> None:
        config = DatasetPipelineConfig.empty()
        assert config.source("phishtank").enabled is False
        assert config.source("openphish").enabled is False
        assert config.source("uci_phishing").enabled is False

    def test_unknown_source_returns_a_disabled_default(self) -> None:
        config = DatasetPipelineConfig.empty()
        assert config.source("not_a_real_source").enabled is False

    def test_from_env_disabled_by_default(self) -> None:
        config = DatasetPipelineConfig.from_env({})
        assert config.source("phishtank").enabled is False

    def test_from_env_enables_a_source_with_a_path(self) -> None:
        env = {"PHISHSCAN_ML_PHISHTANK_ENABLED": "true", "PHISHSCAN_ML_PHISHTANK_PATH": "/data/phishtank.csv"}
        config = DatasetPipelineConfig.from_env(env)
        source = config.source("phishtank")
        assert source.enabled is True
        assert str(source.path) == "/data/phishtank.csv"

    def test_from_env_enabled_flag_without_a_path_stays_disabled(self) -> None:
        """A stray ENABLED=true with no PATH must never silently try to
        load from nothing — see config.py's docstring on this exact case."""
        env = {"PHISHSCAN_ML_PHISHTANK_ENABLED": "true"}
        config = DatasetPipelineConfig.from_env(env)
        assert config.source("phishtank").enabled is False

    def test_from_env_path_without_enabled_stays_disabled(self) -> None:
        env = {"PHISHSCAN_ML_PHISHTANK_PATH": "/data/phishtank.csv"}
        config = DatasetPipelineConfig.from_env(env)
        assert config.source("phishtank").enabled is False
