from __future__ import annotations

import ast
import inspect
import textwrap

import pytest

from ml.dataset.labels import Label
from ml.semantic import training as training_module
from ml.semantic.errors import SemanticError, SemanticErrorCode
from ml.semantic.model import SemanticEncoderConfig
from ml.semantic.training import SemanticOnlyTrainer, SemanticTrainingConfig, _class_weights
from tests.ml.semantic.conftest import LONG_URL, make_normalized_sample


def _balanced_samples(n_per_class: int = 4) -> list:  # type: ignore[type-arg]
    samples = []
    for i in range(n_per_class):
        samples.append(
            make_normalized_sample(sample_id=f"phish-{i}", url=f"https://secure-{i}.verify.example/login", label=Label.PHISHING)
        )
        samples.append(
            make_normalized_sample(sample_id=f"legit-{i}", url=f"https://shop-{i}.example.com/", label=Label.LEGITIMATE)
        )
    return samples


def _small_config(seed: int, **overrides: object) -> SemanticEncoderConfig:
    defaults = dict(max_sequence_length=32, embedding_dimension=8, num_heads=2, num_layers=1, feed_forward_dimension=16, seed=seed)
    defaults.update(overrides)
    return SemanticEncoderConfig(**defaults)  # type: ignore[arg-type]


class TestClassWeights:
    def test_balanced_classes_get_equal_weight(self) -> None:
        assert _class_weights([Label.PHISHING, Label.LEGITIMATE]) == (1.0, 1.0)

    def test_rare_class_gets_a_higher_weight(self) -> None:
        legitimate_weight, phishing_weight = _class_weights([Label.LEGITIMATE] * 9 + [Label.PHISHING])
        assert phishing_weight > legitimate_weight

    def test_missing_a_class_raises(self) -> None:
        with pytest.raises(SemanticError) as excinfo:
            _class_weights([Label.LEGITIMATE, Label.LEGITIMATE])
        assert excinfo.value.code is SemanticErrorCode.EMPTY_INPUT


class TestSemanticOnlyTrainerFit:
    def test_trains_without_crashing_and_produces_a_model(self) -> None:
        trainer = SemanticOnlyTrainer(
            encoder_config=_small_config(seed=7),
            training_config=SemanticTrainingConfig(random_seed=7, epochs=3, batch_size=4, early_stopping=False),
        )
        result = trainer.train(_balanced_samples())

        assert result.model is not None
        assert len(result.epoch_history) == 3
        assert all(e.train_loss >= 0 for e in result.epoch_history)

    def test_empty_training_set_raises(self) -> None:
        trainer = SemanticOnlyTrainer()
        with pytest.raises(SemanticError) as excinfo:
            trainer.train([])
        assert excinfo.value.code is SemanticErrorCode.EMPTY_INPUT

    def test_early_stopping_halts_before_configured_epochs(self) -> None:
        trainer = SemanticOnlyTrainer(
            encoder_config=_small_config(seed=3),
            training_config=SemanticTrainingConfig(
                random_seed=3, epochs=50, batch_size=4, early_stopping=True, patience=2, learning_rate=0.0
            ),
        )
        samples = _balanced_samples()
        result = trainer.train(samples, samples)

        assert result.stopped_early is True
        assert len(result.epoch_history) < 50

    def test_reproducible_with_the_same_seed(self) -> None:
        samples = _balanced_samples()

        def make_trainer() -> SemanticOnlyTrainer:
            return SemanticOnlyTrainer(
                encoder_config=_small_config(seed=42),
                training_config=SemanticTrainingConfig(random_seed=42, epochs=2, batch_size=4, early_stopping=False),
            )

        result_a = make_trainer().train(samples)
        result_b = make_trainer().train(samples)

        assert [e.train_loss for e in result_a.epoch_history] == [e.train_loss for e in result_b.epoch_history]

    def test_reports_truncation_rate(self) -> None:
        trainer = SemanticOnlyTrainer(
            encoder_config=_small_config(seed=1, max_sequence_length=16),
            training_config=SemanticTrainingConfig(random_seed=1, epochs=1, batch_size=8, early_stopping=False),
        )
        samples = _balanced_samples() + [make_normalized_sample(sample_id="long", url=LONG_URL, label=Label.PHISHING)]

        result = trainer.train(samples)

        assert result.train_truncated_count >= 1
        assert 0.0 < result.train_truncated_fraction <= 1.0

    def test_validation_set_used_for_checkpoint_selection(self) -> None:
        trainer = SemanticOnlyTrainer(
            encoder_config=_small_config(seed=5),
            training_config=SemanticTrainingConfig(random_seed=5, epochs=4, batch_size=4, early_stopping=False),
        )
        samples = _balanced_samples()

        result = trainer.train(samples, samples)

        assert all(e.validation_loss is not None for e in result.epoch_history)
        assert 1 <= result.best_epoch <= 4


class TestTruncationIsDescriptiveOnly:
    """Audit section 13: `truncated` / `original_length` are input metadata
    reported for observability — they must never feed the loss, the class
    weights, sample selection, or early stopping."""

    def test_loss_and_class_weight_helpers_never_read_truncation_metadata(self) -> None:
        for fn in (training_module.SemanticOnlyTrainer._batch_loss, training_module._class_weights):
            tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
            attrs = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
            assert "truncated" not in attrs
            assert "original_length" not in attrs

    def test_train_reads_truncated_only_to_populate_the_reported_count(self) -> None:
        train_source = inspect.getsource(training_module.SemanticOnlyTrainer.train)
        tree = ast.parse(textwrap.dedent(train_source))
        truncated_reads = [
            node for node in ast.walk(tree) if isinstance(node, ast.Attribute) and node.attr == "truncated"
        ]
        assert len(truncated_reads) == 1
        assert "train_truncated_count = sum(1 for t in train_tokenized if t.truncated)" in train_source

    def test_a_varying_truncation_rate_is_reported_not_silently_absorbed(self) -> None:
        samples = _balanced_samples(3) + [
            make_normalized_sample(sample_id="long", url="https://a.example/" + "x" * 400, label=Label.PHISHING),
            make_normalized_sample(sample_id="long2", url="https://b.example/" + "y" * 400, label=Label.LEGITIMATE),
        ]

        def run(max_sequence_length: int) -> int:
            trainer = SemanticOnlyTrainer(
                encoder_config=_small_config(seed=9, max_sequence_length=max_sequence_length),
                training_config=SemanticTrainingConfig(random_seed=9, epochs=1, batch_size=8, early_stopping=False),
            )
            return trainer.train(samples).train_truncated_count

        assert run(64) == 2  # only the two 400-char samples are truncated
        assert run(512) == 0  # nothing truncated — the rate genuinely varied
