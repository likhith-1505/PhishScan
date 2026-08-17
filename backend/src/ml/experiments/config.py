"""`ComparisonExperimentConfig` — one shared configuration for the whole
comparison run, so nothing about the dataset, split, label handling,
threshold policy, or seed is ever duplicated (and risks drifting) between
the graph and semantic sides. Each branch's own architecture config
(`GraphSAGEConfig`/`SemanticEncoderConfig`) and training config
(`SupervisedTrainingConfig`/`SemanticTrainingConfig`) are still branch-
specific — genuinely different models need genuinely different
hyperparameters — but everything *about the comparison itself* lives here
once.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from ml.dataset.cold_start import ColdStartThresholds
from ml.experiments.errors import ComparisonError, ComparisonErrorCode
from ml.graphsage.model import GraphSAGEConfig
from ml.graphsage.supervised_training import SupervisedTrainingConfig
from ml.graphsage.threshold import ThresholdCriterion
from ml.semantic.model import SemanticEncoderConfig
from ml.semantic.training import SemanticTrainingConfig


@dataclass(frozen=True)
class ComparisonExperimentConfig:
    experiment_id: str
    dataset_description: str
    """Free-text description of what dataset this run actually used — e.g.
    `"synthetic fixture (tests/ml/experiments/fixtures.py)"`. Never a real
    dataset's name unless one was genuinely used — see
    `ml/dataset/__init__.py`'s "REAL DATASET STATUS" note, which applies
    here identically to both branches."""

    graph_encoder_config: GraphSAGEConfig
    graph_training_config: SupervisedTrainingConfig
    semantic_encoder_config: SemanticEncoderConfig
    semantic_training_config: SemanticTrainingConfig

    threshold_criterion: ThresholdCriterion = ThresholdCriterion.MAX_F1
    """The **same policy** is applied to both models — see
    `experiment.py`. This does not mean both models end up with the same
    numeric threshold; each is selected against that model's own
    validation-set probabilities, per this milestone's "same
    threshold-selection method" requirement (a method, not a shared
    number)."""
    target_recall: float = 0.9
    cold_start_thresholds: ColdStartThresholds = field(default_factory=ColdStartThresholds)
    long_url_threshold: int = 100
    random_seed: int = 1337

    def __post_init__(self) -> None:
        seeds = {
            self.random_seed,
            self.graph_encoder_config.seed,
            self.graph_training_config.random_seed,
            self.semantic_encoder_config.seed,
            self.semantic_training_config.random_seed,
        }
        if len(seeds) != 1:
            raise ComparisonError(
                ComparisonErrorCode.CONFIG_MISMATCH,
                "ComparisonExperimentConfig.random_seed must match every branch config's own seed "
                f"— reproducibility requires one seed, not several that could silently drift apart (found {sorted(seeds)})",
            )

    def to_json_dict(self) -> dict[str, object]:
        return {
            "experiment_id": self.experiment_id,
            "dataset_description": self.dataset_description,
            "graph_encoder_config": asdict(self.graph_encoder_config),
            "graph_training_config": asdict(self.graph_training_config),
            "semantic_encoder_config": asdict(self.semantic_encoder_config),
            "semantic_training_config": asdict(self.semantic_training_config),
            "threshold_criterion": self.threshold_criterion.value,
            "target_recall": self.target_recall,
            "cold_start_thresholds": asdict(self.cold_start_thresholds),
            "long_url_threshold": self.long_url_threshold,
            "random_seed": self.random_seed,
        }
