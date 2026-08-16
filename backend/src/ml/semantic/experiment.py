"""`run_semantic_experiment` — the semantic branch's counterpart to
`ml.dataset.experiment.run_experiment`, structurally mirrored (same field
names/shape) so a graph-only and a semantic-only run are directly
comparable, per this milestone's spec: "Create a shared experiment result
structure where practical."

TRAIN fits the model, VALIDATION selects a checkpoint (early stopping) and
a decision threshold, TEST is evaluated exactly once with the frozen
threshold — the same discipline `ml.dataset.experiment` follows.

Reuses `ml.graphsage.metrics`/`ml.graphsage.threshold` directly rather than
a second implementation — a deliberate, spec-mandated exception to this
package's general independence from `ml.graphsage` (see this package's
`__init__.py`): those two modules are generic, label/probability-only
utilities with no graph-specific logic, the same category of exception
`ml/dataset/` already makes for the production URL normalizer.
"""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass

from ml.dataset.labels import Label
from ml.dataset.splits import SplitAssignment
from ml.dataset.types import NormalizedSample
from ml.graphsage.metrics import ClassificationMetrics, evaluate
from ml.graphsage.threshold import ThresholdCriterion, ThresholdSelection, select_threshold
from ml.semantic.classifier import SemanticOnlyModel
from ml.semantic.errors import SemanticError, SemanticErrorCode
from ml.semantic.input import SemanticInputBuilder
from ml.semantic.model import SemanticEncoderConfig
from ml.semantic.tokenizer import CharTokenizer, CharTokenizerConfig
from ml.semantic.training import SemanticOnlyTrainer, SemanticTrainingConfig, SemanticTrainingResult
from ml.semantic.url_groups import UrlDiagnosticFlag, stratify_by_flag


@dataclass(frozen=True)
class SemanticExperimentConfig:
    experiment_id: str
    encoder_config: SemanticEncoderConfig
    training_config: SemanticTrainingConfig
    dataset_description: str
    """Free-text description of what dataset this run actually used — e.g.
    `"synthetic fixture (tests/ml/semantic/fixtures.py)"`. Never a real
    dataset's name unless one was genuinely used; see `ml/dataset/__init__.py`'s
    "REAL DATASET STATUS" note, which applies here identically."""
    threshold_criterion: ThresholdCriterion = ThresholdCriterion.MAX_F1
    target_recall: float = 0.9
    long_url_threshold: int = 100
    random_seed: int = 1337

    def __post_init__(self) -> None:
        if self.encoder_config.seed != self.random_seed or self.training_config.random_seed != self.random_seed:
            raise SemanticError(
                SemanticErrorCode.CONFIG_MISMATCH,
                "SemanticExperimentConfig.random_seed must match both encoder_config.seed and training_config.random_seed",
            )

    def to_json_dict(self) -> dict[str, object]:
        return {
            "experiment_id": self.experiment_id,
            "encoder_config": asdict(self.encoder_config),
            "training_config": asdict(self.training_config),
            "dataset_description": self.dataset_description,
            "threshold_criterion": self.threshold_criterion.value,
            "target_recall": self.target_recall,
            "long_url_threshold": self.long_url_threshold,
            "random_seed": self.random_seed,
        }


@dataclass(frozen=True)
class SemanticExperimentTimings:
    tokenization_ms: float
    training_ms: float
    validation_evaluation_ms: float
    test_evaluation_ms: float
    single_target_inference_ms: float
    """Semantic-model-only latency — tokenize + encode + classify one URL.
    Deliberately excludes any infrastructure-enrichment latency, which this
    branch never performs at all (see this package's `__init__.py`)."""


@dataclass(frozen=True)
class SemanticExperimentResult:
    config: SemanticExperimentConfig
    model: SemanticOnlyModel
    training_result: SemanticTrainingResult
    threshold_selection: ThresholdSelection
    test_metrics: ClassificationMetrics
    test_metrics_by_url_group: dict[UrlDiagnosticFlag, ClassificationMetrics | None]
    split_assignment: SplitAssignment[NormalizedSample]
    timings_ms: SemanticExperimentTimings


def _probabilities_and_labels(
    model: SemanticOnlyModel, samples: list[NormalizedSample], tokenizer: CharTokenizer, input_builder: SemanticInputBuilder
) -> tuple[list[float], list[int]]:
    probabilities: list[float] = []
    for sample in samples:
        tokenized = tokenizer.encode(sample.normalized_url.canonical)
        batch = input_builder.build([tokenized])
        probabilities.append(float(model.predict_proba(batch)[0].item()))
    labels = [1 if s.label is Label.PHISHING else 0 for s in samples]
    return probabilities, labels


def _metrics_by_url_group(
    model: SemanticOnlyModel,
    test_samples: list[NormalizedSample],
    train_samples: list[NormalizedSample],
    threshold: float,
    long_url_threshold: int,
    max_sequence_length: int,
    tokenizer: CharTokenizer,
    input_builder: SemanticInputBuilder,
) -> dict[UrlDiagnosticFlag, ClassificationMetrics | None]:
    grouped = stratify_by_flag(
        test_samples, train_samples, max_sequence_length=max_sequence_length, long_url_threshold=long_url_threshold
    )
    result: dict[UrlDiagnosticFlag, ClassificationMetrics | None] = {}
    for flag, group_samples in grouped.items():
        if not group_samples:
            result[flag] = None
            continue
        probabilities, labels = _probabilities_and_labels(model, group_samples, tokenizer, input_builder)
        result[flag] = evaluate(probabilities, labels, threshold=threshold)
    return result


def run_semantic_experiment(
    split_assignment: SplitAssignment[NormalizedSample], config: SemanticExperimentConfig
) -> SemanticExperimentResult:
    if not split_assignment.train:
        raise SemanticError(SemanticErrorCode.EMPTY_INPUT, "cannot run an experiment with an empty training split")
    if not split_assignment.validation:
        # Same reasoning as ml.dataset.experiment.run_experiment: threshold
        # selection and checkpoint selection both need a genuinely
        # held-out validation set, never a fallback to training data.
        raise SemanticError(SemanticErrorCode.EMPTY_INPUT, "cannot run an experiment with an empty validation split")

    trainer = SemanticOnlyTrainer(encoder_config=config.encoder_config, training_config=config.training_config)
    tokenizer_config = CharTokenizerConfig(max_sequence_length=config.encoder_config.max_sequence_length)
    tokenizer = CharTokenizer(tokenizer_config)
    input_builder = SemanticInputBuilder(tokenizer_config)

    tokenization_started = time.perf_counter()
    for sample in split_assignment.train:
        tokenizer.encode(sample.normalized_url.canonical)
    tokenization_ms = round((time.perf_counter() - tokenization_started) * 1000, 3)

    training_started = time.perf_counter()
    training_result = trainer.train(split_assignment.train, split_assignment.validation)
    training_ms = round((time.perf_counter() - training_started) * 1000, 3)

    model = training_result.model
    model.eval()

    validation_started = time.perf_counter()
    validation_probabilities, validation_labels = _probabilities_and_labels(
        model, split_assignment.validation, tokenizer, input_builder
    )
    validation_evaluation_ms = round((time.perf_counter() - validation_started) * 1000, 3)

    threshold_selection = select_threshold(
        validation_probabilities,
        validation_labels,
        criterion=config.threshold_criterion,
        target_recall=config.target_recall,
    )

    test_started = time.perf_counter()
    test_probabilities, test_labels = _probabilities_and_labels(model, split_assignment.test, tokenizer, input_builder)
    test_evaluation_ms = round((time.perf_counter() - test_started) * 1000, 3)
    test_metrics = evaluate(test_probabilities, test_labels, threshold=threshold_selection.threshold)

    test_metrics_by_group = _metrics_by_url_group(
        model,
        split_assignment.test,
        split_assignment.train,
        threshold_selection.threshold,
        config.long_url_threshold,
        config.encoder_config.max_sequence_length,
        tokenizer,
        input_builder,
    )

    single_target_ms = 0.0
    if split_assignment.test:
        single_started = time.perf_counter()
        _probabilities_and_labels(model, split_assignment.test[:1], tokenizer, input_builder)
        single_target_ms = round((time.perf_counter() - single_started) * 1000, 3)

    timings = SemanticExperimentTimings(
        tokenization_ms=tokenization_ms,
        training_ms=training_ms,
        validation_evaluation_ms=validation_evaluation_ms,
        test_evaluation_ms=test_evaluation_ms,
        single_target_inference_ms=single_target_ms,
    )

    return SemanticExperimentResult(
        config=config,
        model=model,
        training_result=training_result,
        threshold_selection=threshold_selection,
        test_metrics=test_metrics,
        test_metrics_by_url_group=test_metrics_by_group,
        split_assignment=split_assignment,
        timings_ms=timings,
    )
