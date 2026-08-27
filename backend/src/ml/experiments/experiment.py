"""`run_comparison_experiment` — trains both branches independently on the
*same* underlying samples and split, and evaluates them under a controlled,
apples-to-apples protocol. No fusion happens here; see this package's
`__init__.py` for the explicit scope boundary.

    NormalizedSample list
        -> chronological_split (shared, generic — see ml.dataset.splits)
        -> align_samples        (per-sample graph availability — ml.experiments.alignment)
        -> GraphOnlyTrainer / SemanticOnlyTrainer  (independent, each on its own available train/validation subset)
        -> select_threshold     (same policy, each on its own validation subset — ml.graphsage.threshold)
        -> coverage + manifest  (ml.experiments.coverage / manifest)
        -> per-modality test metrics, joint-subset test metrics, cold-start-
           stratified metrics, truncation-stratified metrics
        -> prediction rows, disagreement, correlation, calibration (joint subset)
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from ml.dataset.cold_start import ColdStartGroup, stratify_samples
from ml.dataset.graph_provider import GraphProvider
from ml.dataset.labels import Label
from ml.dataset.splits import SplitAssignment, TemporalSplitConfig, chronological_split
from ml.dataset.types import GraphSample, NormalizedSample
from ml.experiments.alignment import AlignmentResult, align_samples, reject_duplicate_sample_ids
from ml.experiments.config import ComparisonExperimentConfig
from ml.experiments.coverage import CoverageReport, compute_coverage
from ml.experiments.disagreement import DisagreementReport, compute_disagreement
from ml.experiments.errors import ComparisonError, ComparisonErrorCode
from ml.experiments.manifest import ManifestEntry, build_manifest
from ml.experiments.predictions import ModalityPredictionRow, PredictionRow
from ml.experiments.stats import (
    CalibrationDiagnostic,
    CorrelationReport,
    compute_correlation,
    evaluate_calibration,
)
from ml.graphsage.classifier import GraphOnlyModel
from ml.graphsage.features import GraphFeatureEncoder
from ml.graphsage.input_builder import GraphSAGEInput, GraphSAGEInputBuilder
from ml.graphsage.metrics import ClassificationMetrics, evaluate
from ml.graphsage.supervised_training import GraphOnlyTrainer, SupervisedTrainingResult
from ml.graphsage.threshold import ThresholdSelection, select_threshold
from ml.semantic.classifier import SemanticOnlyModel
from ml.semantic.input import SemanticBatch, SemanticInputBuilder
from ml.semantic.tokenizer import CharTokenizer, CharTokenizerConfig
from ml.semantic.training import SemanticOnlyTrainer, SemanticTrainingResult


@dataclass(frozen=True)
class ComparisonTimings:
    graph_feature_construction_ms: float
    """Encoding + tensor-building time for every test sample the graph
    branch evaluated — measured separately from inference below, per this
    milestone's spec."""
    graph_inference_ms: float
    semantic_tokenization_ms: float
    semantic_inference_ms: float
    aggregation_ms: float
    """Coverage/manifest/disagreement/correlation/calibration computation —
    the comparison layer's own overhead, kept separate from either model's
    inference time. Nothing here, or anywhere else in this module, includes
    external DNS/RDAP/CT enrichment latency (see `ml/experiments/__init__.py`)."""


@dataclass(frozen=True)
class ComparisonExperimentResult:
    config: ComparisonExperimentConfig
    graph_model: GraphOnlyModel
    semantic_model: SemanticOnlyModel
    graph_training_result: SupervisedTrainingResult
    semantic_training_result: SemanticTrainingResult
    graph_threshold_selection: ThresholdSelection
    semantic_threshold_selection: ThresholdSelection
    split_assignment: SplitAssignment[NormalizedSample]
    alignment: AlignmentResult
    coverage: CoverageReport
    manifest: list[ManifestEntry]

    graph_test_metrics: ClassificationMetrics
    """Over every test sample the graph branch could evaluate (its own
    full available subset) — not restricted to the joint subset."""
    semantic_test_metrics: ClassificationMetrics
    """Over every test sample (the semantic branch can evaluate all of
    them)."""
    joint_graph_test_metrics: ClassificationMetrics
    """**The primary comparison** — the graph model, evaluated only on the
    subset both modalities could process."""
    joint_semantic_test_metrics: ClassificationMetrics
    """**The primary comparison** — the semantic model, over that same
    joint subset."""

    graph_metrics_by_cold_start_group: dict[ColdStartGroup, ClassificationMetrics | None]
    semantic_metrics_by_cold_start_group: dict[ColdStartGroup, ClassificationMetrics | None]
    """Both computed over the joint subset, grouped by the *graph* branch's
    own cold-start groups — the semantic model's behaviour is never used to
    define or influence the grouping."""

    semantic_metrics_by_truncation: dict[bool, ClassificationMetrics | None]
    """Keyed by `TokenizedUrl.truncated` (`True`/`False`), over the full
    semantic test set — never inferred from raw URL length alone."""
    semantic_truncation_rate: float

    prediction_rows: list[PredictionRow]
    """Joint subset only — the fusion-experiment input. For the per-sample
    backing of the *full-coverage* metrics above, see
    `graph_test_predictions` / `semantic_test_predictions`."""
    graph_test_predictions: list[ModalityPredictionRow]
    """One row per test sample the graph branch evaluated (its full
    available subset) — makes `graph_test_metrics` independently
    reconstructible from an artifact."""
    semantic_test_predictions: list[ModalityPredictionRow]
    """One row per test sample the semantic branch evaluated (all of
    them) — makes `semantic_test_metrics` independently reconstructible."""
    disagreement: DisagreementReport
    correlation: CorrelationReport
    graph_calibration: CalibrationDiagnostic
    semantic_calibration: CalibrationDiagnostic

    timings_ms: ComparisonTimings


def _graph_labels(samples: list[GraphSample]) -> list[int]:
    return [1 if s.label is Label.PHISHING else 0 for s in samples]


def _semantic_labels(samples: list[NormalizedSample]) -> list[int]:
    return [1 if s.label is Label.PHISHING else 0 for s in samples]


def _build_graph_inputs(
    samples: list[GraphSample], feature_encoder: GraphFeatureEncoder, input_builder: GraphSAGEInputBuilder
) -> list[GraphSAGEInput]:
    return [input_builder.build(feature_encoder.encode_graph(s.graph, s.reference_time)) for s in samples]


def _graph_predict(model: GraphOnlyModel, graph_inputs: list[GraphSAGEInput]) -> list[float]:
    return [float(model.predict_proba(graph_input).item()) for graph_input in graph_inputs]


def _build_semantic_batches(samples: list[NormalizedSample], tokenizer: CharTokenizer, input_builder: SemanticInputBuilder) -> list[SemanticBatch]:
    return [input_builder.build([tokenizer.encode(s.normalized_url.canonical)]) for s in samples]


def _semantic_predict(model: SemanticOnlyModel, batches: list[SemanticBatch]) -> list[float]:
    return [float(model.predict_proba(batch)[0].item()) for batch in batches]


def _join_by_id[V](sample_ids: list[str], values: list[V], wanted_ids: list[str]) -> list[V]:
    """Join `values` (parallel to `sample_ids`, in whatever order the
    modality happened to produce them) to `wanted_ids` **by sample id**,
    never by position. A modality that evaluates its test samples in a
    different order still lines up correctly against the joint subset —
    shuffling one modality's prediction order cannot change any joint
    metric, disagreement count, or correlation.
    """
    by_id = dict(zip(sample_ids, values, strict=True))
    if len(by_id) != len(sample_ids):
        raise ComparisonError(
            ComparisonErrorCode.ALIGNMENT_MISMATCH,
            f"per-id join found {len(by_id)} distinct sample ids among {len(sample_ids)} rows "
            "— a duplicate sample id reached the comparison layer (should have been rejected by align_samples)",
        )
    return [by_id[i] for i in wanted_ids]


def _modality_prediction_rows(
    sample_ids: list[str],
    target_domains: list[str],
    labels: list[int],
    probabilities: list[float],
    *,
    modality: str,
    threshold: float,
) -> list[ModalityPredictionRow]:
    return [
        ModalityPredictionRow(
            sample_id=sample_id,
            target_domain=target_domain,
            label=Label.PHISHING if label == 1 else Label.LEGITIMATE,
            modality=modality,
            probability=probability,
            threshold=threshold,
            prediction=probability >= threshold,
        )
        for sample_id, target_domain, label, probability in zip(
            sample_ids, target_domains, labels, probabilities, strict=True
        )
    ]


def _metrics_by_group[K](
    probabilities_by_id: dict[str, float], labels_by_id: dict[str, int], groups: dict[K, list[str]], threshold: float
) -> dict[K, ClassificationMetrics | None]:
    result: dict[K, ClassificationMetrics | None] = {}
    for group, sample_ids in groups.items():
        if not sample_ids:
            result[group] = None
            continue
        probabilities = [probabilities_by_id[i] for i in sample_ids]
        labels = [labels_by_id[i] for i in sample_ids]
        result[group] = evaluate(probabilities, labels, threshold=threshold)
    return result


def run_comparison_experiment(
    normalized_samples: list[NormalizedSample],
    graph_provider: GraphProvider,
    split_config: TemporalSplitConfig,
    config: ComparisonExperimentConfig,
) -> ComparisonExperimentResult:
    if not normalized_samples:
        raise ComparisonError(ComparisonErrorCode.NO_SAMPLES, "no samples to compare")
    reject_duplicate_sample_ids(normalized_samples)

    assignment = chronological_split(normalized_samples, split_config)
    if not assignment.train or not assignment.validation:
        raise ComparisonError(ComparisonErrorCode.EMPTY_SPLIT, "the shared train/validation split must both be nonempty")

    alignment = align_samples(normalized_samples, graph_provider)

    train_ids = [s.sample_id for s in assignment.train]
    validation_ids = [s.sample_id for s in assignment.validation]
    test_ids = [s.sample_id for s in assignment.test]

    graph_train = [alignment.graph_samples_by_id[i] for i in train_ids if i in alignment.graph_samples_by_id]
    graph_validation = [alignment.graph_samples_by_id[i] for i in validation_ids if i in alignment.graph_samples_by_id]
    graph_test = [alignment.graph_samples_by_id[i] for i in test_ids if i in alignment.graph_samples_by_id]
    if not graph_train or not graph_validation:
        raise ComparisonError(
            ComparisonErrorCode.EMPTY_SPLIT, "the graph branch has no usable train/validation samples after alignment"
        )

    semantic_train = assignment.train
    semantic_validation = assignment.validation
    semantic_test = assignment.test

    # --- train independently ---
    graph_trainer = GraphOnlyTrainer(encoder_config=config.graph_encoder_config, training_config=config.graph_training_config)
    graph_training_result = graph_trainer.train(graph_train, graph_validation)
    graph_model = graph_training_result.model
    graph_model.eval()

    semantic_trainer = SemanticOnlyTrainer(
        encoder_config=config.semantic_encoder_config, training_config=config.semantic_training_config
    )
    semantic_training_result = semantic_trainer.train(semantic_train, semantic_validation)
    semantic_model = semantic_training_result.model
    semantic_model.eval()

    graph_feature_encoder = GraphFeatureEncoder(hash_buckets=config.graph_encoder_config.hash_buckets)
    graph_input_builder = GraphSAGEInputBuilder()
    semantic_tokenizer_config = CharTokenizerConfig(max_sequence_length=config.semantic_encoder_config.max_sequence_length)
    semantic_tokenizer = CharTokenizer(semantic_tokenizer_config)
    semantic_input_builder = SemanticInputBuilder(semantic_tokenizer_config)

    # --- threshold selection: same policy, each on its own validation subset ---
    graph_val_inputs = _build_graph_inputs(graph_validation, graph_feature_encoder, graph_input_builder)
    graph_val_probabilities = _graph_predict(graph_model, graph_val_inputs)
    graph_val_labels = _graph_labels(graph_validation)
    graph_threshold_selection = select_threshold(
        graph_val_probabilities, graph_val_labels, criterion=config.threshold_criterion, target_recall=config.target_recall
    )

    semantic_val_batches = _build_semantic_batches(semantic_validation, semantic_tokenizer, semantic_input_builder)
    semantic_val_probabilities = _semantic_predict(semantic_model, semantic_val_batches)
    semantic_val_labels = _semantic_labels(semantic_validation)
    semantic_threshold_selection = select_threshold(
        semantic_val_probabilities, semantic_val_labels, criterion=config.threshold_criterion, target_recall=config.target_recall
    )

    # --- coverage + manifest (test split) ---
    coverage = compute_coverage(alignment, test_ids)
    manifest = build_manifest(test_ids, alignment, tokenizer=semantic_tokenizer, cold_start_thresholds=config.cold_start_thresholds)

    # --- per-modality full-coverage test metrics, timed separately ---
    feature_started = time.perf_counter()
    graph_test_inputs = _build_graph_inputs(graph_test, graph_feature_encoder, graph_input_builder)
    graph_feature_construction_ms = round((time.perf_counter() - feature_started) * 1000, 3)

    inference_started = time.perf_counter()
    graph_test_probabilities = _graph_predict(graph_model, graph_test_inputs)
    graph_inference_ms = round((time.perf_counter() - inference_started) * 1000, 3)

    graph_test_labels = _graph_labels(graph_test)
    graph_test_metrics = evaluate(graph_test_probabilities, graph_test_labels, threshold=graph_threshold_selection.threshold)
    graph_test_predictions = _modality_prediction_rows(
        [s.sample_id for s in graph_test],
        [s.target_domain for s in graph_test],
        graph_test_labels,
        graph_test_probabilities,
        modality="graph",
        threshold=graph_threshold_selection.threshold,
    )

    tokenize_started = time.perf_counter()
    semantic_test_batches = _build_semantic_batches(semantic_test, semantic_tokenizer, semantic_input_builder)
    semantic_tokenization_ms = round((time.perf_counter() - tokenize_started) * 1000, 3)

    semantic_inference_started = time.perf_counter()
    semantic_test_probabilities = _semantic_predict(semantic_model, semantic_test_batches)
    semantic_inference_ms = round((time.perf_counter() - semantic_inference_started) * 1000, 3)

    semantic_test_labels = _semantic_labels(semantic_test)
    semantic_test_metrics = evaluate(
        semantic_test_probabilities, semantic_test_labels, threshold=semantic_threshold_selection.threshold
    )
    semantic_test_predictions = _modality_prediction_rows(
        [s.sample_id for s in semantic_test],
        [s.target_domain for s in semantic_test],
        semantic_test_labels,
        semantic_test_probabilities,
        modality="semantic",
        threshold=semantic_threshold_selection.threshold,
    )

    aggregation_started = time.perf_counter()

    # --- joint subset: the primary, apples-to-apples comparison ---
    joint_ids = sorted(alignment.joint_available_ids & set(test_ids))
    graph_probabilities_by_id = dict(zip([s.sample_id for s in graph_test], graph_test_probabilities, strict=True))
    graph_labels_by_id = dict(zip([s.sample_id for s in graph_test], graph_test_labels, strict=True))
    semantic_probabilities_by_id = dict(zip([s.sample_id for s in semantic_test], semantic_test_probabilities, strict=True))
    semantic_labels_by_id = dict(zip([s.sample_id for s in semantic_test], semantic_test_labels, strict=True))

    graph_test_ids = [s.sample_id for s in graph_test]
    semantic_test_ids = [s.sample_id for s in semantic_test]
    joint_graph_probabilities = _join_by_id(graph_test_ids, graph_test_probabilities, joint_ids)
    joint_labels = _join_by_id(graph_test_ids, graph_test_labels, joint_ids)
    joint_semantic_probabilities = _join_by_id(semantic_test_ids, semantic_test_probabilities, joint_ids)

    joint_graph_test_metrics = evaluate(joint_graph_probabilities, joint_labels, threshold=graph_threshold_selection.threshold)
    joint_semantic_test_metrics = evaluate(
        joint_semantic_probabilities, joint_labels, threshold=semantic_threshold_selection.threshold
    )

    # --- cold-start-stratified metrics (joint subset, graph-defined groups) ---
    joint_graph_samples = [alignment.graph_samples_by_id[i] for i in joint_ids]
    cold_start_groups = stratify_samples(joint_graph_samples, config.cold_start_thresholds)
    cold_start_group_ids: dict[ColdStartGroup, list[str]] = {
        group: [s.sample_id for s in samples] for group, samples in cold_start_groups.items()
    }

    graph_metrics_by_group = _metrics_by_group(
        graph_probabilities_by_id, graph_labels_by_id, cold_start_group_ids, graph_threshold_selection.threshold
    )
    semantic_metrics_by_group = _metrics_by_group(
        semantic_probabilities_by_id, graph_labels_by_id, cold_start_group_ids, semantic_threshold_selection.threshold
    )

    # --- truncation-stratified metrics (full semantic test coverage) ---
    truncated_ids: list[str] = []
    non_truncated_ids: list[str] = []
    for sample in semantic_test:
        tokenized = semantic_tokenizer.encode(sample.normalized_url.canonical)
        (truncated_ids if tokenized.truncated else non_truncated_ids).append(sample.sample_id)
    truncation_ids: dict[bool, list[str]] = {True: truncated_ids, False: non_truncated_ids}
    semantic_metrics_by_truncation = _metrics_by_group(
        semantic_probabilities_by_id, semantic_labels_by_id, truncation_ids, semantic_threshold_selection.threshold
    )
    semantic_truncation_rate = round(len(truncated_ids) / len(semantic_test), 6) if semantic_test else 0.0

    # --- prediction rows, disagreement, correlation (joint subset) ---
    manifest_by_id = {entry.sample_id: entry for entry in manifest}
    prediction_rows: list[PredictionRow] = []
    for sample_id, graph_probability, semantic_probability in zip(
        joint_ids, joint_graph_probabilities, joint_semantic_probabilities, strict=True
    ):
        entry = manifest_by_id[sample_id]
        assert entry.graph_context_group is not None  # joint subset always has a graph
        prediction_rows.append(
            PredictionRow(
                sample_id=sample_id,
                target_domain=entry.target_domain,
                label=entry.label,
                graph_probability=graph_probability,
                semantic_probability=semantic_probability,
                graph_prediction=graph_probability >= graph_threshold_selection.threshold,
                semantic_prediction=semantic_probability >= semantic_threshold_selection.threshold,
                graph_context_group=entry.graph_context_group,
                url_length=entry.url_length,
                semantic_truncated=entry.semantic_truncated,
            )
        )

    disagreement = compute_disagreement(prediction_rows)
    correlation = compute_correlation(
        joint_graph_probabilities,
        joint_semantic_probabilities,
        [row.graph_prediction for row in prediction_rows],
        [row.semantic_prediction for row in prediction_rows],
    )

    graph_calibration = evaluate_calibration(graph_test_probabilities, graph_test_labels)
    semantic_calibration = evaluate_calibration(semantic_test_probabilities, semantic_test_labels)

    aggregation_ms = round((time.perf_counter() - aggregation_started) * 1000, 3)

    timings = ComparisonTimings(
        graph_feature_construction_ms=graph_feature_construction_ms,
        graph_inference_ms=graph_inference_ms,
        semantic_tokenization_ms=semantic_tokenization_ms,
        semantic_inference_ms=semantic_inference_ms,
        aggregation_ms=aggregation_ms,
    )

    return ComparisonExperimentResult(
        config=config,
        graph_model=graph_model,
        semantic_model=semantic_model,
        graph_training_result=graph_training_result,
        semantic_training_result=semantic_training_result,
        graph_threshold_selection=graph_threshold_selection,
        semantic_threshold_selection=semantic_threshold_selection,
        split_assignment=assignment,
        alignment=alignment,
        coverage=coverage,
        manifest=manifest,
        graph_test_metrics=graph_test_metrics,
        semantic_test_metrics=semantic_test_metrics,
        joint_graph_test_metrics=joint_graph_test_metrics,
        joint_semantic_test_metrics=joint_semantic_test_metrics,
        graph_metrics_by_cold_start_group=graph_metrics_by_group,
        semantic_metrics_by_cold_start_group=semantic_metrics_by_group,
        semantic_metrics_by_truncation=semantic_metrics_by_truncation,
        semantic_truncation_rate=semantic_truncation_rate,
        prediction_rows=prediction_rows,
        graph_test_predictions=graph_test_predictions,
        semantic_test_predictions=semantic_test_predictions,
        disagreement=disagreement,
        correlation=correlation,
        graph_calibration=graph_calibration,
        semantic_calibration=semantic_calibration,
        timings_ms=timings,
    )
