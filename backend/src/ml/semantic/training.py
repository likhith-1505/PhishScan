"""`SemanticOnlyTrainer` — supervised training for `SemanticOnlyModel`.

Deliberately consistent with `ml.graphsage.supervised_training.GraphOnlyTrainer`
in *technique* — inverse-frequency class-weighted loss, early stopping on
validation loss, the same configuration shape (learning rate, weight decay,
epochs, batch size, patience, seed) — per this milestone's spec ("do not
introduce a completely different training philosophy without justification").
It is not the same *code*: this package never imports `ml.graphsage` (see
`ml/semantic/__init__.py`), so the small class-weighting helper below is an
independent implementation of the identical formula, not a shared import.

Operates on `NormalizedSample` (`ml/dataset/types.py`), not `GraphSample` —
the semantic branch needs no `InfrastructureGraph` at all. Reusing
`NormalizedSample` (rather than a second, semantic-specific sample type) is
what keeps a `GraphSample` and a `NormalizedSample` sharing the same
`sample_id`/`label`/`reference_time`/`source` identity, so the graph and
semantic experiments can later be compared on exactly the same underlying
samples (see `ml/dataset/splits.py`'s generic `chronological_split`).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

import torch
import torch.nn.functional as F

from ml.dataset.labels import Label
from ml.dataset.types import NormalizedSample
from ml.semantic.classifier import SemanticOnlyModel
from ml.semantic.errors import SemanticError, SemanticErrorCode
from ml.semantic.input import SemanticBatch, SemanticInputBuilder
from ml.semantic.model import SemanticEncoderConfig
from ml.semantic.seeding import seed_everything
from ml.semantic.tokenizer import CharTokenizer, CharTokenizerConfig, TokenizedUrl


@dataclass(frozen=True)
class SemanticTrainingConfig:
    learning_rate: float = 0.01
    weight_decay: float = 1e-4
    epochs: int = 30
    batch_size: int = 8
    early_stopping: bool = True
    patience: int = 5
    random_seed: int = 1337
    classifier_hidden_dimension: int = 16


@dataclass(frozen=True)
class SemanticEpochMetrics:
    epoch: int
    train_loss: float
    validation_loss: float | None
    duration_ms: float


@dataclass(frozen=True)
class SemanticTrainingResult:
    model: SemanticOnlyModel
    epoch_history: list[SemanticEpochMetrics] = field(default_factory=list)
    best_epoch: int = 0
    stopped_early: bool = False
    legitimate_weight: float = 1.0
    phishing_weight: float = 1.0
    train_truncated_count: int = 0
    train_truncated_fraction: float = 0.0
    """What fraction of the *training* samples' normalized URLs exceeded
    `max_sequence_length` and were truncated (see `tokenizer.py`'s
    truncation policy) — the "percentage of samples truncated" this
    milestone's spec asks to report, measured where truncation actually
    happens rather than left as a silent effect."""


def _class_weights(labels: list[Label]) -> tuple[float, float]:
    """`total / (2 * class_count)` per class — identical formula to
    `ml.graphsage.supervised_training._class_weights`, reimplemented here
    rather than imported (see module docstring)."""
    n_total = len(labels)
    n_phishing = sum(1 for label in labels if label is Label.PHISHING)
    n_legitimate = n_total - n_phishing
    if n_phishing == 0 or n_legitimate == 0:
        raise SemanticError(
            SemanticErrorCode.EMPTY_INPUT,
            f"supervised training needs both classes present; got {n_phishing} phishing and {n_legitimate} legitimate samples",
        )
    return (n_total / (2 * n_legitimate), n_total / (2 * n_phishing))


class SemanticOnlyTrainer:
    def __init__(
        self,
        *,
        encoder_config: SemanticEncoderConfig | None = None,
        tokenizer: CharTokenizer | None = None,
        input_builder: SemanticInputBuilder | None = None,
        training_config: SemanticTrainingConfig | None = None,
    ) -> None:
        self._encoder_config = encoder_config or SemanticEncoderConfig()
        tokenizer_config = CharTokenizerConfig(max_sequence_length=self._encoder_config.max_sequence_length)
        self._tokenizer = tokenizer or CharTokenizer(tokenizer_config)
        self._input_builder = input_builder or SemanticInputBuilder(tokenizer_config)
        self._training_config = training_config or SemanticTrainingConfig()

    def _tokenize(self, samples: list[NormalizedSample]) -> list[TokenizedUrl]:
        return [self._tokenizer.encode(sample.normalized_url.canonical) for sample in samples]

    def _batch_loss(
        self,
        model: SemanticOnlyModel,
        batch: SemanticBatch,
        labels: list[Label],
        weights: tuple[float, float],
    ) -> torch.Tensor:
        legitimate_weight, phishing_weight = weights
        targets = torch.tensor([1.0 if label is Label.PHISHING else 0.0 for label in labels])
        sample_weights = torch.tensor([phishing_weight if label is Label.PHISHING else legitimate_weight for label in labels])

        logits = model.forward(batch)
        loss: torch.Tensor = F.binary_cross_entropy_with_logits(logits, targets, weight=sample_weights)
        return loss

    def train(
        self,
        train_samples: list[NormalizedSample],
        validation_samples: list[NormalizedSample] | None = None,
    ) -> SemanticTrainingResult:
        if not train_samples:
            raise SemanticError(SemanticErrorCode.EMPTY_INPUT, "no training samples provided")

        config = self._training_config
        seed_everything(config.random_seed)

        train_labels = [s.label for s in train_samples]
        legitimate_weight, phishing_weight = _class_weights(train_labels)

        model = SemanticOnlyModel(self._encoder_config, classifier_hidden_dimension=config.classifier_hidden_dimension)
        optimizer = torch.optim.Adam(model.parameters(), lr=config.learning_rate, weight_decay=config.weight_decay)

        train_tokenized = self._tokenize(train_samples)
        train_truncated_count = sum(1 for t in train_tokenized if t.truncated)
        train_truncated_fraction = round(train_truncated_count / len(train_tokenized), 6)

        validation_tokenized = self._tokenize(validation_samples) if validation_samples else []
        validation_labels = [s.label for s in validation_samples] if validation_samples else []

        best_state: dict[str, torch.Tensor] | None = None
        best_validation_loss = float("inf")
        best_epoch = 0
        epochs_without_improvement = 0
        stopped_early = False
        history: list[SemanticEpochMetrics] = []

        for epoch in range(1, config.epochs + 1):
            epoch_started = time.perf_counter()
            model.train()
            batch_losses: list[float] = []
            for start in range(0, len(train_tokenized), config.batch_size):
                batch_tokenized = train_tokenized[start : start + config.batch_size]
                batch_labels = train_labels[start : start + config.batch_size]
                batch = self._input_builder.build(batch_tokenized)

                optimizer.zero_grad()
                loss = self._batch_loss(model, batch, batch_labels, (legitimate_weight, phishing_weight))
                loss.backward()  # type: ignore[no-untyped-call]  # torch.Tensor.backward is dynamically generated; mypy can't see its signature
                optimizer.step()
                batch_losses.append(float(loss.item()))
            train_loss = sum(batch_losses) / len(batch_losses) if batch_losses else 0.0

            validation_loss: float | None = None
            if validation_tokenized:
                model.eval()
                with torch.no_grad():
                    validation_batch = self._input_builder.build(validation_tokenized)
                    validation_loss = float(
                        self._batch_loss(model, validation_batch, validation_labels, (legitimate_weight, phishing_weight)).item()
                    )

            duration_ms = round((time.perf_counter() - epoch_started) * 1000, 3)
            history.append(
                SemanticEpochMetrics(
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

        return SemanticTrainingResult(
            model=model,
            epoch_history=history,
            best_epoch=best_epoch,
            stopped_early=stopped_early,
            legitimate_weight=legitimate_weight,
            phishing_weight=phishing_weight,
            train_truncated_count=train_truncated_count,
            train_truncated_fraction=train_truncated_fraction,
        )
