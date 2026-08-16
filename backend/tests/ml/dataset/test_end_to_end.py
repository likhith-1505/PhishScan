"""The full offline regression experiment (spec section 27):

    synthetic dataset -> normalize -> dedup -> temporal sample builder
        -> chronological split -> GraphSAGE training -> validation
        -> test -> metrics -> checkpoint -> reload -> test inference

Every result here is produced from `fixtures.py`'s small, deliberately
synthetic dataset — never real phishing/legitimate data (see
`ml/dataset/__init__.py`'s "REAL DATASET STATUS" note). Nothing in this
test's output should ever be quoted as a real-world performance number;
this test exists to prove the *pipeline* is wired correctly end-to-end, not
to produce a result.
"""

from __future__ import annotations

from pathlib import Path

import torch

from ml.dataset.artifacts import write_experiment_artifacts
from ml.dataset.cold_start import ColdStartGroup
from ml.dataset.dedup import deduplicate
from ml.dataset.experiment import ExperimentConfig, run_experiment
from ml.dataset.normalize import normalize_samples
from ml.dataset.splits import chronological_split, derive_boundaries_from_distribution
from ml.dataset.temporal import TemporalSampleBuilder
from ml.graphsage.features import GraphFeatureEncoder
from ml.graphsage.input_builder import GraphSAGEInputBuilder
from ml.graphsage.model import GraphSAGEConfig
from ml.graphsage.model_store import GraphSAGEModelStore
from ml.graphsage.supervised_training import SupervisedTrainingConfig
from ml.graphsage.threshold import ThresholdCriterion
from tests.ml.dataset.fixtures import FUTURE_RELATIONSHIP_DOMAIN, build_synthetic_dataset

_SEED = 4242


class TestSyntheticEndToEndExperiment:
    def test_full_pipeline_runs_and_produces_a_reloadable_checkpoint(self, tmp_path: Path) -> None:
        # 1. Raw dataset -> normalized samples.
        raw_samples, graph_provider = build_synthetic_dataset()
        normalized, normalize_errors = normalize_samples(raw_samples)
        assert normalize_errors == []
        assert len(normalized) == len(raw_samples)

        # 2. Deduplicate (a no-op here — every sample is a distinct
        # domain/time pair — but exercised as part of the real pipeline).
        dedup_result = deduplicate(normalized)
        assert dedup_result.removed_count == 0

        # 3. Temporal sample builder: NormalizedSample -> GraphSample, with
        # graph_at_time applied.
        graph_samples, build_stats = TemporalSampleBuilder(graph_provider).build(dedup_result.kept)
        assert build_stats.skipped_no_graph == 0
        assert build_stats.skipped_target_not_in_graph == 0
        assert len(graph_samples) == len(normalized)

        # The future-dated node/edge on FUTURE_RELATIONSHIP_DOMAIN's graph
        # must already be gone by this point — graph_at_time ran inside
        # the builder, not as a separate manual step.
        future_check_sample = next(s for s in graph_samples if s.target_domain == FUTURE_RELATIONSHIP_DOMAIN)
        assert "ip:203.0.113.250" not in {n.id for n in future_check_sample.graph.nodes}

        # 4. Chronological split, boundaries derived from this dataset's
        # own time coverage (spec section 10).
        split_config = derive_boundaries_from_distribution(graph_samples, train_fraction=0.6, validation_fraction=0.2)
        assignment = chronological_split(graph_samples, split_config)
        assert len(assignment.train) > 0
        assert len(assignment.validation) > 0
        assert len(assignment.test) > 0
        assert assignment.summary.train.phishing_count > 0
        assert assignment.summary.train.legitimate_count > 0
        assert assignment.summary.validation.phishing_count > 0
        assert assignment.summary.validation.legitimate_count > 0

        # 5. Train + evaluate.
        config = ExperimentConfig(
            experiment_id="synthetic-e2e-test",
            encoder_config=GraphSAGEConfig(seed=_SEED, embedding_dimension=8, hidden_dimension=16, fanout_per_layer=(5, 5)),
            training_config=SupervisedTrainingConfig(
                random_seed=_SEED, epochs=6, batch_size=4, early_stopping=True, patience=3
            ),
            dataset_description="synthetic fixture (tests/ml/dataset/fixtures.py) — NOT real data",
            threshold_criterion=ThresholdCriterion.MAX_F1,
            random_seed=_SEED,
        )

        result = run_experiment(assignment, config)

        assert result.test_metrics.confusion_matrix.total == len(assignment.test)
        assert 0.0 <= result.test_metrics.precision <= 1.0
        assert 0.0 <= result.test_metrics.recall <= 1.0
        assert result.timings_ms.training_ms > 0
        assert set(result.test_metrics_by_cold_start_group.keys()) == set(ColdStartGroup)

        # 6. Persist artifacts.
        artifact_dir = write_experiment_artifacts(tmp_path, result)
        for filename in (
            "config.json",
            "metrics.json",
            "confusion_matrix.json",
            "split_summary.json",
            "feature_schema.json",
            "model_metadata.json",
            "model.pt",
            "model.json",
        ):
            assert (artifact_dir / filename).exists(), f"missing artifact: {filename}"

        # 7. Reload the checkpoint and confirm it reproduces the trained
        # model's predictions — the actual save/load/infer proof, not just
        # a round trip on a freshly-initialized model.
        store = GraphSAGEModelStore()
        loaded_model, metadata = store.load_classifier(artifact_dir / "model")
        assert metadata["extra"]["experiment_id"] == "synthetic-e2e-test"

        feature_encoder = GraphFeatureEncoder(hash_buckets=config.encoder_config.hash_buckets)
        input_builder = GraphSAGEInputBuilder()
        test_sample = assignment.test[0]
        encoded = feature_encoder.encode_graph(test_sample.graph, test_sample.reference_time)
        graph_input = input_builder.build(encoded)

        original_probability = result.model.predict_proba(graph_input)
        reloaded_probability = loaded_model.predict_proba(graph_input)
        assert torch.allclose(original_probability, reloaded_probability, atol=1e-6)
