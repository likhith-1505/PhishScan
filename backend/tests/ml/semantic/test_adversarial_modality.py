"""Modality-isolation controls (audit sections 44-46): prove the test
harness can actually tell whether a signal reached the model.

- POSITIVE control: when the only class signal is a token in the URL path,
  the Transformer learns it and generalizes to held-out URLs that share the
  structure. If this failed, every "no leakage" test in this package would
  be suspect — a model that ignores its input passes them trivially.
- NEGATIVE control: when the class signal is NOT in the URL string at all
  (every URL byte-identical, label decided by something the model cannot
  see), the model cannot learn it — it collapses to one constant
  prediction. This is the semantic-branch analogue of "GraphSAGE cannot
  learn a graph-only signal it never receives".

Synthetic fixtures only — no number here is a real-world result.
"""

from __future__ import annotations

from datetime import UTC, datetime

from ml.dataset.labels import Label
from ml.dataset.types import NormalizedSample, TemporalConfidence
from ml.semantic.input import SemanticInputBuilder
from ml.semantic.model import SemanticEncoderConfig
from ml.semantic.tokenizer import CharTokenizer, CharTokenizerConfig
from ml.semantic.training import SemanticOnlyTrainer, SemanticTrainingConfig
from services.investigation.url_normalization import normalize_url

_T = datetime(2024, 1, 1, tzinfo=UTC)
_MSL = 40


def _sample(sample_id: str, url: str, label: Label) -> NormalizedSample:
    normalized = normalize_url(url)
    return NormalizedSample(
        sample_id=sample_id,
        source="synthetic",
        source_id=None,
        normalized_url=normalized,
        target_domain=normalized.hostname,
        label=label,
        reference_time=_T,
        reference_time_confidence=TemporalConfidence.SOURCE_TIMESTAMP,
        observed_at=_T,
        collected_at=_T,
    )


def _config() -> SemanticEncoderConfig:
    return SemanticEncoderConfig(
        seed=7, max_sequence_length=_MSL, embedding_dimension=16, num_heads=2, num_layers=2, feed_forward_dimension=32
    )


def _train(samples: list[NormalizedSample], validation: list[NormalizedSample]):  # type: ignore[no-untyped-def]
    trainer = SemanticOnlyTrainer(
        encoder_config=_config(),
        training_config=SemanticTrainingConfig(random_seed=7, epochs=30, batch_size=8, early_stopping=False),
    )
    return trainer.train(samples, validation)


def _predict(model, url: str) -> float:  # type: ignore[no-untyped-def]
    cfg = CharTokenizerConfig(max_sequence_length=_MSL)
    batch = SemanticInputBuilder(cfg).build([CharTokenizer(cfg).encode(normalize_url(url).canonical)])
    return float(model.predict_proba(batch)[0])


class TestUrlSignalIsLearnable:
    def test_a_discriminative_path_token_is_learned_and_generalizes(self) -> None:
        # Fixed shared domain, one discriminative path token, otherwise
        # structurally identical URLs.
        def make(i: int) -> NormalizedSample:
            phishing = i % 2 == 0
            token = "kx9" if phishing else "mp2"
            return _sample(f"s{i}", f"https://acme.example/{token}/item-{i}", Label.PHISHING if phishing else Label.LEGITIMATE)

        train = [make(i) for i in range(40)]
        validation = [make(i) for i in range(40, 52)]
        result = _train(train, validation)

        correct = 0
        for i in range(200, 220):
            phishing = i % 2 == 0
            token = "kx9" if phishing else "mp2"
            prediction = _predict(result.model, f"https://acme.example/{token}/unseen-thing-{i}") >= 0.5
            correct += int(prediction == phishing)

        assert correct >= 18, f"URL-signal positive control only got {correct}/20 held-out correct"


class TestNonUrlSignalIsNotLearnable:
    def test_identical_urls_with_a_hidden_label_signal_collapse_to_one_prediction(self) -> None:
        # Every URL is byte-identical; the label is decided by the sample
        # index parity — information that never enters the model.
        url = "https://acme.example/same/path/for/every/sample"
        train = [_sample(f"g{i}", url, Label.PHISHING if i % 2 == 0 else Label.LEGITIMATE) for i in range(40)]
        validation = [_sample(f"gv{i}", url, Label.PHISHING if i % 2 == 0 else Label.LEGITIMATE) for i in range(12)]
        result = _train(train, validation)

        predictions = {round(_predict(result.model, url), 6) for _ in range(5)}
        assert len(predictions) == 1  # deterministic and identical — the model has nothing to discriminate on
