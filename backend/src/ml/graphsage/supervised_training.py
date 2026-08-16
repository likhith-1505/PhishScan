"""`GraphOnlyTrainer` — supervised training for `GraphOnlyModel`.

A separate trainer from `ml.graphsage.training.GraphSAGETrainer`
(deliberately — that one trains the *encoder* with an unsupervised
proximity loss and never reads a label, by design; see its module
docstring). This one trains the full `GraphOnlyModel` (encoder +
classification head) end-to-end against `GraphSample.label`, for the one
purpose this milestone exists to serve: measuring whether the graph
representation carries usable phishing-vs-legitimate signal at all.

Handles class imbalance via a straightforward, documented method —
inverse-frequency per-sample loss weighting — rather than oversampling
(oversampling changes the effective training distribution in a way that's
easy to get wrong silently; a weighted loss is simpler to reason about and
to unit-test). See `_class_weights`.

Early stopping monitors validation loss (not F1 or any thresholded metric —
early stopping shouldn't depend on a decision threshold that hasn't been
chosen yet; see `ml.graphsage.threshold`, which runs *after* training).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

import torch
import torch.nn.functional as F

from ml.dataset.labels import Label
from ml.dataset.types import GraphSample
from ml.graphsage.classifier import GraphOnlyModel
from ml.graphsage.errors import GraphSAGEError, GraphSAGEErrorCode
from ml.graphsage.features import GraphFeatureEncoder
from ml.graphsage.input_builder import GraphSAGEInput, GraphSAGEInputBuilder
from ml.graphsage.model import GraphSAGEConfig
from ml.graphsage.seeding import seed_everything


@dataclass(frozen=True)
class SupervisedTrainingConfig:
    learning_rate: float = 0.01
    weight_decay: float = 1e-4
    epochs: int = 30
    batch_size: int = 8
    early_stopping: bool = True
    patience: int = 5
    random_seed: int = 1337
    classifier_hidden_dimension: int = 16


@dataclass(frozen=True)
class EpochMetrics:
    epoch: int
    train_loss: float
    validation_loss: float | None
    duration_ms: float
    """Wall-clock CPU time for this epoch (train batches + validation pass,
    if any) — see `backend/README.md`'s "CPU performance" note under the
    temporal GraphSAGE training section for observed numbers."""


@dataclass(frozen=True)
class SupervisedTrainingResult:
    model: GraphOnlyModel
    epoch_history: list[EpochMetrics] = field(default_factory=list)
    best_epoch: int = 0
    stopped_early: bool = False
    legitimate_weight: float = 1.0
    phishing_weight: float = 1.0


def _class_weights(labels: list[Label]) -> tuple[float, float]:
    """Inverse-frequency weights: `total / (2 * class_count)` for each
    class, so the rarer class's examples count for more in the loss.
    Both weights are `1.0` for a perfectly balanced batch; a class with
    zero examples raises rather than dividing by zero — supervised training
    needs both classes present, in the training set as a whole at least.
    """
    n_total = len(labels)
    n_phishing = sum(1 for label in labels if label is Label.PHISHING)
    n_legitimate = n_total - n_phishing
    if n_phishing == 0 or n_legitimate == 0:
        raise GraphSAGEError(
            GraphSAGEErrorCode.EMPTY_GRAPH,
            f"supervised training needs both classes present; got {n_phishing} phishing and {n_legitimate} legitimate samples",
        )
    return (n_total / (2 * n_legitimate), n_total / (2 * n_phishing))


class GraphOnlyTrainer:
    def __init__(
        self,
        *,
        encoder_config: GraphSAGEConfig | None = None,
        feature_encoder: GraphFeatureEncoder | None = None,
        input_builder: GraphSAGEInputBuilder | None = None,
        training_config: SupervisedTrainingConfig | None = None,
    ) -> None:
        self._encoder_config = encoder_config or GraphSAGEConfig()
        self._feature_encoder = feature_encoder or GraphFeatureEncoder(hash_buckets=self._encoder_config.hash_buckets)
        self._input_builder = input_builder or GraphSAGEInputBuilder()
        self._training_config = training_config or SupervisedTrainingConfig()

    def _build_inputs(self, samples: list[GraphSample]) -> list[GraphSAGEInput]:
        return [
            self._input_builder.build(self._feature_encoder.encode_graph(sample.graph, sample.reference_time))
            for sample in samples
        ]

    def _batch_loss(
        self,
        model: GraphOnlyModel,
        inputs: list[GraphSAGEInput],
        labels: list[Label],
        weights: tuple[float, float],
        *,
        sample: bool,
    ) -> torch.Tensor:
        legitimate_weight, phishing_weight = weights
        targets = torch.tensor([1.0 if label is Label.PHISHING else 0.0 for label in labels])
        sample_weights = torch.tensor([phishing_weight if label is Label.PHISHING else legitimate_weight for label in labels])

        logits = torch.stack([model.forward(graph_input, sample=sample) for graph_input in inputs])
        loss: torch.Tensor = F.binary_cross_entropy_with_logits(logits, targets, weight=sample_weights)
        return loss

    def train(
        self,
        train_samples: list[GraphSample],
        validation_samples: list[GraphSample] | None = None,
    ) -> SupervisedTrainingResult:
        if not train_samples:
            raise GraphSAGEError(GraphSAGEErrorCode.EMPTY_GRAPH, "no training samples provided")

        config = self._training_config
        seed_everything(config.random_seed)

        train_labels = [s.label for s in train_samples]
        legitimate_weight, phishing_weight = _class_weights(train_labels)

        model = GraphOnlyModel(self._encoder_config, classifier_hidden_dimension=config.classifier_hidden_dimension)
        optimizer = torch.optim.Adam(model.parameters(), lr=config.learning_rate, weight_decay=config.weight_decay)

        train_inputs = self._build_inputs(train_samples)
        validation_inputs = self._build_inputs(validation_samples) if validation_samples else []
        validation_labels = [s.label for s in validation_samples] if validation_samples else []

        best_state: dict[str, torch.Tensor] | None = None
        best_validation_loss = float("inf")
        best_epoch = 0
        epochs_without_improvement = 0
        stopped_early = False
        history: list[EpochMetrics] = []

        for epoch in range(1, config.epochs + 1):
            epoch_started = time.perf_counter()
            model.train()
            batch_losses: list[float] = []
            for start in range(0, len(train_inputs), config.batch_size):
                batch_inputs = train_inputs[start : start + config.batch_size]
                batch_labels = train_labels[start : start + config.batch_size]
                optimizer.zero_grad()
                loss = self._batch_loss(model, batch_inputs, batch_labels, (legitimate_weight, phishing_weight), sample=True)
                loss.backward()  # type: ignore[no-untyped-call]
                optimizer.step()
                batch_losses.append(float(loss.item()))
            train_loss = sum(batch_losses) / len(batch_losses) if batch_losses else 0.0

            validation_loss: float | None = None
            if validation_inputs:
                model.eval()
                with torch.no_grad():
                    validation_loss = float(
                        self._batch_loss(
                            model, validation_inputs, validation_labels, (legitimate_weight, phishing_weight), sample=False
                        ).item()
                    )

            duration_ms = round((time.perf_counter() - epoch_started) * 1000, 3)
            history.append(
                EpochMetrics(
                    epoch=epoch, train_loss=round(train_loss, 6), validation_loss=validation_loss, duration_ms=duration_ms
                )
            )

            if validation_loss is not None:
                if validation_loss < best_validation_loss:
                    best_validation_loss = validation_loss
                    best_epoch = epoch
                    best_state = {k: v.clone() for k, v in model.state_dict().items()}
                    epochs_without_improvement = 0
                else:
                    epochs_without_improvement += 1
                if config.early_stopping and epochs_without_improvement >= config.patience:
                    stopped_early = True
                    break
            else:
                best_epoch = epoch

        if best_state is not None:
            model.load_state_dict(best_state)
        model.eval()

        return SupervisedTrainingResult(
            model=model,
            epoch_history=history,
            best_epoch=best_epoch,
            stopped_early=stopped_early,
            legitimate_weight=legitimate_weight,
            phishing_weight=phishing_weight,
        )
