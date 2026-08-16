from __future__ import annotations

import pytest
import torch

from ml.semantic.errors import SemanticError, SemanticErrorCode
from ml.semantic.input import SemanticInputBuilder
from ml.semantic.tokenizer import PAD_ID, CharTokenizer, CharTokenizerConfig


class TestSemanticInputBuilder:
    def test_batch_shape_matches_configured_max_sequence_length(self) -> None:
        config = CharTokenizerConfig(max_sequence_length=16)
        tokenizer = CharTokenizer(config)
        builder = SemanticInputBuilder(config)

        tokenized = [tokenizer.encode("https://a.example"), tokenizer.encode("https://b.example/x")]
        batch = builder.build(tokenized)

        assert batch.input_ids.shape == (2, 16)
        assert batch.attention_mask.shape == (2, 16)
        assert batch.input_ids.dtype == torch.long
        assert batch.attention_mask.dtype == torch.bool

    def test_padding_marks_only_real_tokens_in_the_attention_mask(self) -> None:
        config = CharTokenizerConfig(max_sequence_length=10)
        tokenizer = CharTokenizer(config)
        builder = SemanticInputBuilder(config)

        tokenized = [tokenizer.encode("ab")]  # <cls> + 2 chars = 3 real tokens
        batch = builder.build(tokenized)

        assert batch.attention_mask[0].sum().item() == 3
        assert bool(batch.attention_mask[0, 3].item()) is False

    def test_pad_id_fills_the_unused_tail(self) -> None:
        config = CharTokenizerConfig(max_sequence_length=10)
        tokenizer = CharTokenizer(config)
        builder = SemanticInputBuilder(config)

        batch = builder.build([tokenizer.encode("a")])
        assert int(batch.input_ids[0, -1].item()) == PAD_ID

    def test_empty_batch_raises(self) -> None:
        builder = SemanticInputBuilder()
        with pytest.raises(SemanticError) as excinfo:
            builder.build([])
        assert excinfo.value.code is SemanticErrorCode.EMPTY_INPUT

    def test_batch_of_different_length_sequences(self) -> None:
        config = CharTokenizerConfig(max_sequence_length=32)
        tokenizer = CharTokenizer(config)
        builder = SemanticInputBuilder(config)

        tokenized = [tokenizer.encode("a"), tokenizer.encode("a" * 20), tokenizer.encode("")]
        batch = builder.build(tokenized)
        assert batch.input_ids.shape == (3, 32)
