"""`SemanticInputBuilder` — the second half of the "clean adapters" split
this package follows (mirroring `ml/graphsage/features.py` ->
`ml/graphsage/input_builder.py`): `tokenizer.py` is pure Python, no torch;
this is the first place `torch` is imported, converting a batch of
`TokenizedUrl`s into fixed-shape tensors.

Every sequence is padded (or already exactly, or truncated already by the
tokenizer) to `CharTokenizerConfig.max_sequence_length` — a fixed, uniform
shape per batch rather than the batch's own longest sequence, so the
positional embedding table (`model.py`) and every shape in this pipeline
stay simple and predictable regardless of what's in a given batch.
"""

from __future__ import annotations

from dataclasses import dataclass

import torch

from ml.semantic.errors import SemanticError, SemanticErrorCode
from ml.semantic.tokenizer import PAD_ID, CharTokenizerConfig, TokenizedUrl


@dataclass(frozen=True)
class SemanticBatch:
    input_ids: torch.Tensor
    """`[batch_size, max_sequence_length]`, `torch.long`."""
    attention_mask: torch.Tensor
    """`[batch_size, max_sequence_length]`, `torch.bool` — `True` for a
    real token (including `<cls>`), `False` for padding."""


class SemanticInputBuilder:
    def __init__(self, config: CharTokenizerConfig | None = None) -> None:
        self.config = config or CharTokenizerConfig()

    def build(self, tokenized: list[TokenizedUrl]) -> SemanticBatch:
        if not tokenized:
            raise SemanticError(SemanticErrorCode.EMPTY_INPUT, "cannot build a batch from zero tokenized URLs")

        max_len = self.config.max_sequence_length
        input_ids = torch.full((len(tokenized), max_len), PAD_ID, dtype=torch.long)
        attention_mask = torch.zeros((len(tokenized), max_len), dtype=torch.bool)

        for row, item in enumerate(tokenized):
            length = min(len(item.token_ids), max_len)
            input_ids[row, :length] = torch.tensor(item.token_ids[:length], dtype=torch.long)
            attention_mask[row, :length] = True

        return SemanticBatch(input_ids=input_ids, attention_mask=attention_mask)
