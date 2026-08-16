from __future__ import annotations

import json
from pathlib import Path

import pytest
import torch

from ml.semantic.classifier import SemanticOnlyModel
from ml.semantic.errors import SemanticError, SemanticErrorCode
from ml.semantic.input import SemanticInputBuilder
from ml.semantic.model import SemanticEncoderConfig
from ml.semantic.model_store import SemanticModelStore
from ml.semantic.seeding import seed_everything
from ml.semantic.tokenizer import CharTokenizer, CharTokenizerConfig


def _batch():  # type: ignore[no-untyped-def]
    config = CharTokenizerConfig(max_sequence_length=32)
    tokenizer = CharTokenizer(config)
    return SemanticInputBuilder(config).build([tokenizer.encode("https://example.com/login")])


class TestRoundTrip:
    def test_save_then_load_reproduces_predictions(self, tmp_path: Path) -> None:
        seed_everything(11)
        config = SemanticEncoderConfig(max_sequence_length=32, embedding_dimension=8, num_heads=2, num_layers=1, feed_forward_dimension=16)
        model = SemanticOnlyModel(config, classifier_hidden_dimension=6)
        model.eval()

        batch = _batch()
        original_probability = model.predict_proba(batch)

        store = SemanticModelStore()
        checkpoint_path = tmp_path / "semantic_model"
        store.save_model(model, checkpoint_path, extra_metadata={"note": "test checkpoint"})

        loaded_model, metadata = store.load_model(checkpoint_path)
        loaded_probability = loaded_model.predict_proba(batch)

        assert torch.allclose(original_probability, loaded_probability, atol=1e-6)
        assert metadata["model_kind"] == "semantic_only_classifier"
        assert metadata["extra"]["note"] == "test checkpoint"
        assert "vocab_fingerprint" in metadata

    def test_load_missing_checkpoint_raises(self, tmp_path: Path) -> None:
        store = SemanticModelStore()
        with pytest.raises(SemanticError) as excinfo:
            store.load_model(tmp_path / "nonexistent")
        assert excinfo.value.code is SemanticErrorCode.INVALID_CHECKPOINT

    def test_reconstructed_architecture_matches_the_saved_config(self, tmp_path: Path) -> None:
        seed_everything(1)
        config = SemanticEncoderConfig(max_sequence_length=64, embedding_dimension=16, num_heads=4, num_layers=2, feed_forward_dimension=32)
        model = SemanticOnlyModel(config, classifier_hidden_dimension=9)
        store = SemanticModelStore()
        checkpoint_path = tmp_path / "arch_checkpoint"
        store.save_model(model, checkpoint_path)

        loaded_model, _ = store.load_model(checkpoint_path)

        assert loaded_model.encoder_config.embedding_dimension == 16
        assert loaded_model.encoder_config.max_sequence_length == 64
        assert loaded_model.classifier_hidden_dimension == 9

    def test_corrupted_vocab_fingerprint_is_rejected(self, tmp_path: Path) -> None:
        seed_everything(1)
        config = SemanticEncoderConfig(max_sequence_length=16, embedding_dimension=8, num_heads=2, num_layers=1, feed_forward_dimension=16)
        model = SemanticOnlyModel(config)
        store = SemanticModelStore()
        checkpoint_path = tmp_path / "tampered"
        store.save_model(model, checkpoint_path)

        metadata_path = checkpoint_path.with_suffix(".json")
        metadata = json.loads(metadata_path.read_text())
        metadata["vocab_fingerprint"] = "not-the-real-fingerprint"
        metadata_path.write_text(json.dumps(metadata))

        with pytest.raises(SemanticError) as excinfo:
            store.load_model(checkpoint_path)
        assert excinfo.value.code is SemanticErrorCode.INVALID_CHECKPOINT

    def test_wrong_model_kind_is_rejected(self, tmp_path: Path) -> None:
        seed_everything(1)
        config = SemanticEncoderConfig(max_sequence_length=16, embedding_dimension=8, num_heads=2, num_layers=1, feed_forward_dimension=16)
        model = SemanticOnlyModel(config)
        store = SemanticModelStore()
        checkpoint_path = tmp_path / "wrong_kind"
        store.save_model(model, checkpoint_path)

        metadata_path = checkpoint_path.with_suffix(".json")
        metadata = json.loads(metadata_path.read_text())
        metadata["model_kind"] = "something_else"
        metadata_path.write_text(json.dumps(metadata))

        with pytest.raises(SemanticError) as excinfo:
            store.load_model(checkpoint_path)
        assert excinfo.value.code is SemanticErrorCode.INVALID_CHECKPOINT

    def test_unsupported_format_version_is_rejected(self, tmp_path: Path) -> None:
        seed_everything(1)
        config = SemanticEncoderConfig(max_sequence_length=16, embedding_dimension=8, num_heads=2, num_layers=1, feed_forward_dimension=16)
        model = SemanticOnlyModel(config)
        store = SemanticModelStore()
        checkpoint_path = tmp_path / "old_version"
        store.save_model(model, checkpoint_path)

        metadata_path = checkpoint_path.with_suffix(".json")
        metadata = json.loads(metadata_path.read_text())
        metadata["format_version"] = 999
        metadata_path.write_text(json.dumps(metadata))

        with pytest.raises(SemanticError) as excinfo:
            store.load_model(checkpoint_path)
        assert excinfo.value.code is SemanticErrorCode.INVALID_CHECKPOINT
