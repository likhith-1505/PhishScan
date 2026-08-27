"""The URL-representation fingerprint (audit section 30): the semantic
encoder and classifier are a pure function of the normalized URL *string*
plus model weights — and of nothing else about the sample.

Changing the label, source, source_id, or reference_time must not move the
embedding or the prediction by a single bit. Changing the URL string
must be *able* to (positive control — otherwise these tests would pass on a
model that ignores its input entirely).
"""

from __future__ import annotations

from datetime import UTC, datetime

import torch

from ml.dataset.labels import Label
from ml.dataset.types import NormalizedSample, TemporalConfidence
from ml.semantic.classifier import SemanticOnlyModel
from ml.semantic.input import SemanticInputBuilder
from ml.semantic.model import SemanticEncoderConfig
from ml.semantic.seeding import seed_everything
from ml.semantic.tokenizer import CharTokenizer, CharTokenizerConfig
from services.investigation.url_normalization import normalize_url

_MSL = 48


def _sample(*, url: str, label: Label, source: str, source_id: str | None, reference_time: datetime) -> NormalizedSample:
    normalized = normalize_url(url)
    return NormalizedSample(
        sample_id="ignored",
        source=source,
        source_id=source_id,
        normalized_url=normalized,
        target_domain=normalized.hostname,
        label=label,
        reference_time=reference_time,
        reference_time_confidence=TemporalConfidence.SOURCE_TIMESTAMP,
        observed_at=reference_time,
        collected_at=reference_time,
    )


def _tools() -> tuple[CharTokenizer, SemanticInputBuilder]:
    cfg = CharTokenizerConfig(max_sequence_length=_MSL)
    return CharTokenizer(cfg), SemanticInputBuilder(cfg)


def _model() -> SemanticOnlyModel:
    seed_everything(17)
    model = SemanticOnlyModel(
        SemanticEncoderConfig(
            max_sequence_length=_MSL, embedding_dimension=16, num_heads=2, num_layers=2, feed_forward_dimension=32, seed=17
        )
    )
    model.eval()
    return model


_URL = "https://example.com/account/confirm?id=42"
_METADATA_VARIANTS = [
    dict(label=Label.PHISHING, source="phishtank", source_id="1", reference_time=datetime(2021, 1, 1, tzinfo=UTC)),
    dict(label=Label.LEGITIMATE, source="openphish", source_id="zzz", reference_time=datetime(2026, 12, 31, tzinfo=UTC)),
    dict(label=Label.LEGITIMATE, source="generic_csv", source_id=None, reference_time=datetime(2019, 6, 15, tzinfo=UTC)),
]


class TestNonUrlMetadataHasZeroInfluence:
    def test_embedding_is_identical_across_every_metadata_variant(self) -> None:
        tokenizer, builder = _tools()
        encoder = _model().encoder

        embeddings = []
        for variant in _METADATA_VARIANTS:
            sample = _sample(url=_URL, **variant)  # type: ignore[arg-type]
            with torch.no_grad():
                embeddings.append(encoder(builder.build([tokenizer.encode(sample.normalized_url.canonical)])))

        for other in embeddings[1:]:
            assert torch.equal(embeddings[0], other)

    def test_prediction_is_identical_across_every_metadata_variant(self) -> None:
        tokenizer, builder = _tools()
        model = _model()

        probabilities = set()
        for variant in _METADATA_VARIANTS:
            sample = _sample(url=_URL, **variant)  # type: ignore[arg-type]
            batch = builder.build([tokenizer.encode(sample.normalized_url.canonical)])
            probabilities.add(float(model.predict_proba(batch)[0]))

        assert len(probabilities) == 1

    def test_positive_control_changing_the_url_string_does_change_the_embedding(self) -> None:
        tokenizer, builder = _tools()
        model = _model()

        def embed(url: str) -> torch.Tensor:
            with torch.no_grad():
                out: torch.Tensor = model.encoder(builder.build([tokenizer.encode(normalize_url(url).canonical)]))
            return out[0]

        base = embed(_URL)
        assert not torch.equal(base, embed("https://example.com/account/confirm?id=43"))
        assert not torch.equal(base, embed("https://totally-different.example/"))
