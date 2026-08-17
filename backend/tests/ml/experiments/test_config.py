from __future__ import annotations

import json

import pytest

from ml.experiments.config import ComparisonExperimentConfig
from ml.experiments.errors import ComparisonError, ComparisonErrorCode
from ml.graphsage.model import GraphSAGEConfig
from ml.graphsage.supervised_training import SupervisedTrainingConfig
from ml.semantic.model import SemanticEncoderConfig
from ml.semantic.training import SemanticTrainingConfig


def _config(seed: int = 42, **overrides: object) -> ComparisonExperimentConfig:
    defaults: dict[str, object] = dict(
        experiment_id="test",
        dataset_description="synthetic",
        graph_encoder_config=GraphSAGEConfig(seed=seed),
        graph_training_config=SupervisedTrainingConfig(random_seed=seed),
        semantic_encoder_config=SemanticEncoderConfig(seed=seed),
        semantic_training_config=SemanticTrainingConfig(random_seed=seed),
        random_seed=seed,
    )
    defaults.update(overrides)
    return ComparisonExperimentConfig(**defaults)  # type: ignore[arg-type]


class TestComparisonExperimentConfig:
    def test_matching_seeds_construct_successfully(self) -> None:
        config = _config(seed=7)
        assert config.random_seed == 7

    def test_mismatched_graph_seed_raises(self) -> None:
        with pytest.raises(ComparisonError) as excinfo:
            _config(seed=1, graph_encoder_config=GraphSAGEConfig(seed=2))
        assert excinfo.value.code is ComparisonErrorCode.CONFIG_MISMATCH

    def test_mismatched_semantic_seed_raises(self) -> None:
        with pytest.raises(ComparisonError) as excinfo:
            _config(seed=1, semantic_training_config=SemanticTrainingConfig(random_seed=99))
        assert excinfo.value.code is ComparisonErrorCode.CONFIG_MISMATCH

    def test_to_json_dict_is_json_serializable(self) -> None:
        config = _config(seed=3)
        payload = config.to_json_dict()
        serialized = json.dumps(payload)
        assert "experiment_id" in serialized
