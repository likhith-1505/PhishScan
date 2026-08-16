from __future__ import annotations

import pytest
import torch

from ml.semantic.errors import SemanticError, SemanticErrorCode
from ml.semantic.input import SemanticInputBuilder
from ml.semantic.model import SemanticEncoderConfig, SemanticUrlEncoder
from ml.semantic.seeding import seed_everything
from ml.semantic.tokenizer import CharTokenizer, CharTokenizerConfig


def _batch(urls: list[str], max_sequence_length: int = 32):  # type: ignore[no-untyped-def]
    config = CharTokenizerConfig(max_sequence_length=max_sequence_length)
    tokenizer = CharTokenizer(config)
    return SemanticInputBuilder(config).build([tokenizer.encode(u) for u in urls])


class TestSemanticUrlEncoderShape:
    def test_forward_returns_one_embedding_per_sequence(self) -> None:
        seed_everything(1)
        config = SemanticEncoderConfig(max_sequence_length=32, embedding_dimension=16, num_heads=2, num_layers=2, feed_forward_dimension=32)
        model = SemanticUrlEncoder(config)
        model.eval()

        batch = _batch(["https://a.example", "https://b.example/x?y=z"], max_sequence_length=32)
        with torch.no_grad():
            embeddings = model(batch)

        assert embeddings.shape == (2, 16)

    def test_runs_on_cpu_only(self) -> None:
        seed_everything(1)
        config = SemanticEncoderConfig(max_sequence_length=16, embedding_dimension=8, num_heads=2, num_layers=1, feed_forward_dimension=16)
        model = SemanticUrlEncoder(config)
        for param in model.parameters():
            assert param.device.type == "cpu"

        batch = _batch(["https://a.example"], max_sequence_length=16)
        assert batch.input_ids.device.type == "cpu"
        with torch.no_grad():
            embedding = model(batch)
        assert embedding.device.type == "cpu"

    def test_deterministic_given_the_same_seed(self) -> None:
        config = SemanticEncoderConfig(max_sequence_length=16, embedding_dimension=8, num_heads=2, num_layers=1, feed_forward_dimension=16)
        batch = _batch(["https://a.example/login"], max_sequence_length=16)

        seed_everything(7)
        model_a = SemanticUrlEncoder(config)
        model_a.eval()
        with torch.no_grad():
            embedding_a = model_a(batch)

        seed_everything(7)
        model_b = SemanticUrlEncoder(config)
        model_b.eval()
        with torch.no_grad():
            embedding_b = model_b(batch)

        assert torch.equal(embedding_a, embedding_b)


class TestEmptyAndShortSequences:
    def test_empty_url_still_produces_a_finite_embedding(self) -> None:
        seed_everything(1)
        config = SemanticEncoderConfig(max_sequence_length=16, embedding_dimension=8, num_heads=2, num_layers=1, feed_forward_dimension=16)
        model = SemanticUrlEncoder(config)
        model.eval()

        batch = _batch([""], max_sequence_length=16)
        with torch.no_grad():
            embedding = model(batch)

        assert embedding.shape == (1, 8)
        assert not torch.isnan(embedding).any()
        assert not torch.isinf(embedding).any()

    def test_batch_mixing_empty_and_long_sequences_does_not_crash(self) -> None:
        seed_everything(1)
        config = SemanticEncoderConfig(max_sequence_length=32, embedding_dimension=8, num_heads=2, num_layers=1, feed_forward_dimension=16)
        model = SemanticUrlEncoder(config)
        model.eval()

        batch = _batch(["", "a" * 100, "https://example.com/login"], max_sequence_length=32)
        with torch.no_grad():
            embeddings = model(batch)

        assert not torch.isnan(embeddings).any()


class TestSemanticEncoderConfigValidation:
    def test_embedding_dimension_must_be_divisible_by_num_heads(self) -> None:
        with pytest.raises(SemanticError) as excinfo:
            SemanticEncoderConfig(embedding_dimension=10, num_heads=3)
        assert excinfo.value.code is SemanticErrorCode.CONFIG_MISMATCH

    def test_num_layers_must_be_at_least_one(self) -> None:
        with pytest.raises(SemanticError) as excinfo:
            SemanticEncoderConfig(num_layers=0)
        assert excinfo.value.code is SemanticErrorCode.CONFIG_MISMATCH

    def test_max_sequence_length_must_be_at_least_two(self) -> None:
        with pytest.raises(SemanticError) as excinfo:
            SemanticEncoderConfig(max_sequence_length=1)
        assert excinfo.value.code is SemanticErrorCode.CONFIG_MISMATCH
