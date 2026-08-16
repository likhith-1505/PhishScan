"""The full offline regression experiment for the semantic branch (spec
section 19/27):

    synthetic URL dataset -> chronological split (reused from ml.dataset)
        -> SemanticOnlyTrainer -> validation -> test -> metrics
        -> checkpoint -> reload -> test inference

Every result here comes from `fixtures.py`'s small, deliberately synthetic
dataset — never real data (see `ml/dataset/__init__.py`'s "REAL DATASET
STATUS" note, which applies here identically). Nothing in this test's
output should ever be quoted as a real-world performance number.
"""

from __future__ import annotations

from pathlib import Path

import torch

from ml.dataset.splits import chronological_split as split_normalized_samples
from ml.dataset.splits import derive_boundaries_from_distribution
from ml.graphsage.threshold import ThresholdCriterion
from ml.semantic.artifacts import write_semantic_experiment_artifacts
from ml.semantic.experiment import SemanticExperimentConfig, run_semantic_experiment
from ml.semantic.input import SemanticInputBuilder
from ml.semantic.model import SemanticEncoderConfig
from ml.semantic.model_store import SemanticModelStore
from ml.semantic.tokenizer import CharTokenizer, CharTokenizerConfig
from ml.semantic.training import SemanticTrainingConfig
from ml.semantic.url_groups import UrlDiagnosticFlag
from tests.ml.semantic.fixtures import build_synthetic_semantic_dataset

_SEED = 5151


class TestSyntheticSemanticEndToEndExperiment:
    def test_full_pipeline_runs_and_produces_a_reloadable_checkpoint(self, tmp_path: Path) -> None:
        samples = build_synthetic_semantic_dataset()

        # Same chronological split framework as the graph branch — see
        # ml/dataset/splits.py's module docstring.
        split_config = derive_boundaries_from_distribution(samples, train_fraction=0.6, validation_fraction=0.2)
        assignment = split_normalized_samples(samples, split_config)
        assert len(assignment.train) > 0
        assert len(assignment.validation) > 0
        assert len(assignment.test) > 0
        assert assignment.summary.train.phishing_count > 0
        assert assignment.summary.train.legitimate_count > 0

        config = SemanticExperimentConfig(
            experiment_id="synthetic-semantic-e2e-test",
            encoder_config=SemanticEncoderConfig(
                seed=_SEED, max_sequence_length=64, embedding_dimension=16, num_heads=2, num_layers=2, feed_forward_dimension=32
            ),
            training_config=SemanticTrainingConfig(random_seed=_SEED, epochs=6, batch_size=4, early_stopping=True, patience=3),
            dataset_description="synthetic fixture (tests/ml/semantic/fixtures.py) - NOT real data",
            threshold_criterion=ThresholdCriterion.MAX_F1,
            random_seed=_SEED,
        )

        result = run_semantic_experiment(assignment, config)

        assert result.test_metrics.confusion_matrix.total == len(assignment.test)
        assert 0.0 <= result.test_metrics.precision <= 1.0
        assert 0.0 <= result.test_metrics.recall <= 1.0
        assert result.timings_ms.training_ms > 0
        assert set(result.test_metrics_by_url_group.keys()) == set(UrlDiagnosticFlag)

        artifact_dir = write_semantic_experiment_artifacts(tmp_path, result)
        for filename in (
            "config.json",
            "metrics.json",
            "confusion_matrix.json",
            "tokenizer_schema.json",
            "model_metadata.json",
            "model.pt",
            "model.json",
        ):
            assert (artifact_dir / filename).exists(), f"missing artifact: {filename}"

        store = SemanticModelStore()
        loaded_model, metadata = store.load_model(artifact_dir / "model")
        assert metadata["extra"]["experiment_id"] == "synthetic-semantic-e2e-test"

        tokenizer_config = CharTokenizerConfig(max_sequence_length=config.encoder_config.max_sequence_length)
        tokenizer = CharTokenizer(tokenizer_config)
        input_builder = SemanticInputBuilder(tokenizer_config)
        test_sample = assignment.test[0]
        batch = input_builder.build([tokenizer.encode(test_sample.normalized_url.canonical)])

        original_probability = result.model.predict_proba(batch)
        reloaded_probability = loaded_model.predict_proba(batch)
        assert torch.allclose(original_probability, reloaded_probability, atol=1e-6)
