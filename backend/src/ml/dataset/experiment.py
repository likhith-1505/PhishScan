"""`run_experiment` — orchestrates one full graph-only training + evaluation
run: TRAIN fits the model, VALIDATION selects a checkpoint (early stopping)
and a decision threshold, TEST is evaluated exactly once, with the frozen
threshold, and never touched before that.

Lives in `ml/dataset/` rather than `ml/graphsage/` deliberately: this
module's whole job is orchestrating dataset splits (`splits.py`,
`overlap.py`, `cold_start.py`) around a training/evaluation call into
`ml.graphsage` — the dependency is one-directional (`ml/dataset` depends on
`ml/graphsage`, never the reverse), keeping `ml/graphsage/` itself free of
any notion of splits, sources, or experiments.
"""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field

from ml.dataset.cold_start import ColdStartGroup, ColdStartThresholds, stratify_samples
from ml.dataset.labels import Label
from ml.dataset.overlap import OverlapReport, compute_overlap_diagnostics
from ml.dataset.splits import SplitAssignment
from ml.dataset.types import GraphSample
from ml.graphsage.classifier import GraphOnlyModel
from ml.graphsage.errors import GraphSAGEError, GraphSAGEErrorCode
from ml.graphsage.features import GraphFeatureEncoder
from ml.graphsage.input_builder import GraphSAGEInputBuilder
from ml.graphsage.metrics import ClassificationMetrics, evaluate
from ml.graphsage.model import GraphSAGEConfig
from ml.graphsage.supervised_training import (
    GraphOnlyTrainer,
    SupervisedTrainingConfig,
    SupervisedTrainingResult,
)
from ml.graphsage.threshold import ThresholdCriterion, ThresholdSelection, select_threshold


@dataclass(frozen=True)
class ExperimentConfig:
    """Everything needed to reconstruct this exact run — see section 20 of
    this milestone's spec: "every evaluation run should be reconstructable
    from the saved configuration." `random_seed` seeds Python/NumPy/PyTorch
    together (via `ml.graphsage.seeding.seed_everything`, called inside
    `GraphOnlyTrainer.train`) *and* graph-sampling (`GraphSAGEConfig.seed`,
    which this experiment forces to equal `random_seed` — see `__post_init__`)
    so there is exactly one seed to record, not several that could drift
    apart.
    """

    experiment_id: str
    encoder_config: GraphSAGEConfig
    training_config: SupervisedTrainingConfig
    dataset_description: str
    """Free-text description of what dataset/sources this run actually
    used — e.g. `"synthetic fixture (tests/ml/dataset/fixtures.py)"`. Never
    a real dataset's name unless a real dataset was genuinely used; see
    `ml/dataset/__init__.py`'s "REAL DATASET STATUS" note."""
    threshold_criterion: ThresholdCriterion = ThresholdCriterion.MAX_F1
    target_recall: float = 0.9
    cold_start_thresholds: ColdStartThresholds = field(default_factory=ColdStartThresholds)
    random_seed: int = 1337

    def __post_init__(self) -> None:
        if self.encoder_config.seed != self.random_seed or self.training_config.random_seed != self.random_seed:
            raise GraphSAGEError(
                GraphSAGEErrorCode.CONFIG_MISMATCH,
                "ExperimentConfig.random_seed must match both encoder_config.seed and training_config.random_seed "
                "— reproducibility requires one seed, not several that could silently drift apart",
            )

    def to_json_dict(self) -> dict[str, object]:
        return {
            "experiment_id": self.experiment_id,
            "encoder_config": asdict(self.encoder_config),
            "training_config": asdict(self.training_config),
            "dataset_description": self.dataset_description,
            "threshold_criterion": self.threshold_criterion.value,
            "target_recall": self.target_recall,
            "cold_start_thresholds": asdict(self.cold_start_thresholds),
            "random_seed": self.random_seed,
        }


@dataclass(frozen=True)
class ExperimentTimings:
    training_ms: float
    validation_evaluation_ms: float
    test_evaluation_ms: float
    single_target_inference_ms: float
    """Time to score exactly one `GraphSample` end-to-end (feature encode +
    tensor build + forward pass) — the closest analogue this offline
    experiment has to a single live-investigation call, though it is *not*
    a claim about production request latency: see
    `backend/README.md`'s "CPU performance" note, which keeps this
    explicitly separate from external enrichment latency."""


@dataclass(frozen=True)
class ExperimentResult:
    config: ExperimentConfig
    model: GraphOnlyModel
    training_result: SupervisedTrainingResult
    threshold_selection: ThresholdSelection
    test_metrics: ClassificationMetrics
    test_metrics_by_cold_start_group: dict[ColdStartGroup, ClassificationMetrics | None]
    split_assignment: SplitAssignment[GraphSample]
    overlap_report: OverlapReport
    timings_ms: ExperimentTimings


def _probabilities_and_labels(
    model: GraphOnlyModel, samples: list[GraphSample], feature_encoder: GraphFeatureEncoder, input_builder: GraphSAGEInputBuilder
) -> tuple[list[float], list[int]]:
    probabilities: list[float] = []
    for sample in samples:
        encoded = feature_encoder.encode_graph(sample.graph, sample.reference_time)
        graph_input = input_builder.build(encoded)
        probabilities.append(float(model.predict_proba(graph_input).item()))
    labels = [1 if s.label is Label.PHISHING else 0 for s in samples]
    return probabilities, labels


def _metrics_by_cold_start_group(
    model: GraphOnlyModel,
    samples: list[GraphSample],
    threshold: float,
    thresholds: ColdStartThresholds,
    feature_encoder: GraphFeatureEncoder,
    input_builder: GraphSAGEInputBuilder,
) -> dict[ColdStartGroup, ClassificationMetrics | None]:
    grouped = stratify_samples(samples, thresholds)
    result: dict[ColdStartGroup, ClassificationMetrics | None] = {}
    for group, group_samples in grouped.items():
        if not group_samples:
            result[group] = None
            continue
        probabilities, labels = _probabilities_and_labels(model, group_samples, feature_encoder, input_builder)
        result[group] = evaluate(probabilities, labels, threshold=threshold)
    return result


def run_experiment(split_assignment: SplitAssignment[GraphSample], config: ExperimentConfig) -> ExperimentResult:
    """Runs TRAIN -> VALIDATION (checkpoint + threshold selection) -> TEST
    (frozen threshold, evaluated exactly once) and returns everything an
    `artifacts.py::write_experiment_artifacts` call needs to persist.
    Raises `GraphSAGEError(EMPTY_GRAPH)` if the training split has no
    samples — this is a hard precondition, not something to silently work
    around with a degenerate model.
    """
    if not split_assignment.train:
        raise GraphSAGEError(GraphSAGEErrorCode.EMPTY_GRAPH, "cannot run an experiment with an empty training split")
    if not split_assignment.validation:
        # Threshold selection and early-stopping checkpoint selection both
        # need a validation set genuinely held out from training — silently
        # falling back to scoring the training set itself would tune the
        # threshold on the same data the model was fit on (see section 16 of
        # this milestone's spec: the test set is untouched until the very
        # end, and the validation set exists precisely so the threshold
        # isn't chosen on either training or test data).
        raise GraphSAGEError(GraphSAGEErrorCode.EMPTY_GRAPH, "cannot run an experiment with an empty validation split")

    trainer = GraphOnlyTrainer(encoder_config=config.encoder_config, training_config=config.training_config)

    training_started = time.perf_counter()
    training_result = trainer.train(split_assignment.train, split_assignment.validation)
    training_ms = round((time.perf_counter() - training_started) * 1000, 3)

    feature_encoder = GraphFeatureEncoder(hash_buckets=config.encoder_config.hash_buckets)
    input_builder = GraphSAGEInputBuilder()
    model = training_result.model
    model.eval()

    validation_started = time.perf_counter()
    validation_probabilities, validation_labels = _probabilities_and_labels(
        model, split_assignment.validation, feature_encoder, input_builder
    )
    validation_evaluation_ms = round((time.perf_counter() - validation_started) * 1000, 3)

    threshold_selection = select_threshold(
        validation_probabilities,
        validation_labels,
        criterion=config.threshold_criterion,
        target_recall=config.target_recall,
    )

    test_started = time.perf_counter()
    test_probabilities, test_labels = _probabilities_and_labels(model, split_assignment.test, feature_encoder, input_builder)
    test_evaluation_ms = round((time.perf_counter() - test_started) * 1000, 3)
    test_metrics = evaluate(test_probabilities, test_labels, threshold=threshold_selection.threshold)

    test_metrics_by_group = _metrics_by_cold_start_group(
        model, split_assignment.test, threshold_selection.threshold, config.cold_start_thresholds, feature_encoder, input_builder
    )

    single_target_ms = 0.0
    if split_assignment.test:
        single_started = time.perf_counter()
        _probabilities_and_labels(model, split_assignment.test[:1], feature_encoder, input_builder)
        single_target_ms = round((time.perf_counter() - single_started) * 1000, 3)

    overlap_report = compute_overlap_diagnostics(split_assignment.train, split_assignment.validation, split_assignment.test)

    timings = ExperimentTimings(
        training_ms=training_ms,
        validation_evaluation_ms=validation_evaluation_ms,
        test_evaluation_ms=test_evaluation_ms,
        single_target_inference_ms=single_target_ms,
    )

    return ExperimentResult(
        config=config,
        model=model,
        training_result=training_result,
        threshold_selection=threshold_selection,
        test_metrics=test_metrics,
        test_metrics_by_cold_start_group=test_metrics_by_group,
        split_assignment=split_assignment,
        overlap_report=overlap_report,
        timings_ms=timings,
    )
