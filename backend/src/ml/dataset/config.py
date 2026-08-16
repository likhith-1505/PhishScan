"""Dataset source configuration — environment-driven, off by default.

This is deliberately separate from `config.settings.Settings` (the live
FastAPI service's configuration): the training pipeline is an offline
experiment tool, not part of the running API, and giving it its own config
object keeps that boundary visible rather than growing the app's runtime
settings to include things like a local PhishTank CSV path. Nothing in
`app/` or `services/` reads this module, and this module never reads
`config.settings`.

Every source is disabled unless explicitly turned on — this is how "avoid
downloading datasets automatically unless explicitly configured" is
actually enforced: even with a path set, a source stays inert until
`enabled=True` is set too, so a config file with a stray path left in it
doesn't silently start pulling in data.

Reads `PHISHSCAN_ML_<SOURCE>_ENABLED` / `PHISHSCAN_ML_<SOURCE>_PATH` from
`os.environ` (or an explicit mapping, for tests) — plain environment
variables rather than pydantic-settings, matching the "environment/config
files, no hard-coded absolute paths" requirement without pulling the app's
settings machinery into `ml/`.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from ml.dataset.adapters.base import DatasetSourceConfig

_KNOWN_SOURCES = ("phishtank", "openphish", "uci_phishing")


def _source_config_from_env(env: Mapping[str, str], source: str) -> DatasetSourceConfig:
    prefix = f"PHISHSCAN_ML_{source.upper()}"
    enabled = env.get(f"{prefix}_ENABLED", "false").strip().lower() in ("1", "true", "yes")
    raw_path = env.get(f"{prefix}_PATH", "").strip()
    path = Path(raw_path) if raw_path else None
    return DatasetSourceConfig(enabled=enabled and path is not None, path=path)


@dataclass(frozen=True)
class DatasetPipelineConfig:
    sources: dict[str, DatasetSourceConfig] = field(default_factory=dict)

    def source(self, name: str) -> DatasetSourceConfig:
        return self.sources.get(name, DatasetSourceConfig())

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> DatasetPipelineConfig:
        resolved_env = env if env is not None else os.environ
        return cls(sources={name: _source_config_from_env(resolved_env, name) for name in _KNOWN_SOURCES})

    @classmethod
    def empty(cls) -> DatasetPipelineConfig:
        """Every source disabled — the default for tests and for any run
        that hasn't explicitly configured a real dataset."""
        return cls(sources={name: DatasetSourceConfig() for name in _KNOWN_SOURCES})
