"""`SemanticUrlEncoder` — a small, custom Transformer encoder over
character-tokenized URLs. CPU-only, no pretrained weights, no internet
access at any point.

LIBRARY CHOICE
================
Built directly on `torch.nn.TransformerEncoder`/`TransformerEncoderLayer`
— already a dependency (see `ml/graphsage/`'s CPU-only `torch` pin) — not
HuggingFace `transformers` or any pretrained checkpoint. Three reasons,
all from this milestone's own constraints:

1. "Avoid downloading a huge pretrained model if a smaller model is
   sufficient" and "do not silently depend on internet availability at
   runtime" — a pretrained tokenizer/model would need to either be
   downloaded on first use (a runtime network dependency this project
   avoids everywhere else — see `backend/README.md`'s "Security" note
   under Enrichment) or vendored into the repository (a large, static
   binary asset this project has no mechanism or precedent for shipping).
2. "Consider current image size (~1.15GB) before adding a large pretrained
   ecosystem" — `transformers` plus a real pretrained checkpoint would add
   real, unavoidable weight beyond what `torch`/`torch_geometric` already
   cost.
3. There is, today, no real dataset to fine-tune a large pretrained model
   against anyway (see `ml/dataset/__init__.py`) — a giant language model
   sized for natural-language pretraining is not "a practical baseline"
   for character-tokenized URLs at this project's actual scale.

A small custom encoder needs zero new dependencies, is fully inspectable,
and is exactly sized for what it's actually being asked to do.

ARCHITECTURE
==============
Token embedding + learned positional embedding -> `nn.TransformerEncoder`
stack -> mean-pool... no: **`<cls>`-token pooling** (the first sequence
position, which `tokenizer.py` always sets to `CLS_ID`) is used as the
pooled `url_embedding`, the standard BERT-style pattern: a dedicated
position the encoder learns to aggregate whole-sequence information into,
rather than averaging over token positions (which would weight a long URL's
many path/query characters the same as its comparatively few, often more
decisive, hostname characters).

Default configuration (`SemanticEncoderConfig`) — a practical baseline, not
a tuned architecture (see this package's `__init__.py`):

    embedding_dimension    64
    num_layers              2
    num_heads                4
    feed_forward_dimension 128
    max_sequence_length    256   (see "SEQUENCE LENGTH" below)
    dropout                0.1

SEQUENCE LENGTH
==================
`max_sequence_length=256` (including the leading `<cls>` token, so 255
characters of actual URL content) is the configured maximum. Character-level
tokenization (see `tokenizer.py`) makes 256 a real, felt constraint —
already-long URLs (deep paths, long query strings, obfuscated phishing
paths) can exceed it. **Truncation is deterministic and policy-documented**:
`CharTokenizer.encode` keeps the first `max_sequence_length - 1` characters
and drops the rest — never the middle, never random. Because the model's
input is always `scheme://hostname...` (see `ml/semantic/__init__.py`),
truncating from the end preserves the scheme, the full hostname, and the
beginning of the path — the parts most likely to carry a phishing signal —
at the cost of the path/query tail on the longest URLs. `TokenizedUrl.truncated`
and `.original_length` make the truncation rate on any given batch/dataset
directly measurable rather than a silent, unreported effect (see
`ml/semantic/experiment.py`'s reported truncation-rate statistic).

BATCH INVARIANCE
==================
`nn.TransformerEncoder` runs a *batched* attention GEMM (and, in eval mode,
an optional NestedTensor fast path) whose CPU float accumulation order
depends on the batch size. `encoder([url])` and that url's row in
`encoder([other, url, ...])` can therefore differ by ~1e-7 — float32
rounding, not cross-sequence attention (a genuine mask/attention leak moves
the embedding by ~1e-1; see `tests/ml/semantic/test_batch_isolation.py`'s
positive control). Every evaluation path in this package encodes one sample
at a time (batch of 1 — see `experiment.py` / `inference.py`), which *is*
exactly reproducible run to run, so no reported metric or saved artifact
depends on batch composition. `enable_nested_tensor=False` would shrink the
residual further but was measured at a 3-8x inference cost for no
research-visible gain, so the default fast path is kept.
"""

from __future__ import annotations

from dataclasses import dataclass

import torch
import torch.nn as nn

from ml.semantic.errors import SemanticError, SemanticErrorCode
from ml.semantic.input import SemanticBatch
from ml.semantic.tokenizer import PAD_ID, VOCAB_SIZE


@dataclass(frozen=True)
class SemanticEncoderConfig:
    vocab_size: int = VOCAB_SIZE
    max_sequence_length: int = 256
    embedding_dimension: int = 64
    num_layers: int = 2
    num_heads: int = 4
    feed_forward_dimension: int = 128
    dropout: float = 0.1
    seed: int = 1337

    def __post_init__(self) -> None:
        if self.embedding_dimension % self.num_heads != 0:
            raise SemanticError(
                SemanticErrorCode.CONFIG_MISMATCH,
                f"embedding_dimension ({self.embedding_dimension}) must be divisible by num_heads ({self.num_heads})",
            )
        if self.num_layers < 1:
            raise SemanticError(SemanticErrorCode.CONFIG_MISMATCH, "num_layers must be at least 1")
        if self.max_sequence_length < 2:
            raise SemanticError(SemanticErrorCode.CONFIG_MISMATCH, "max_sequence_length must be at least 2 (<cls> + 1 character)")


class SemanticUrlEncoder(nn.Module):
    """Does not seed any RNG itself — see `ml.seeding.seed_everything`,
    called by the caller before construction wherever reproducibility
    matters, the same convention `ml.graphsage.model.GraphSAGE` uses."""

    def __init__(self, config: SemanticEncoderConfig) -> None:
        super().__init__()
        self.config = config

        self.token_embedding = nn.Embedding(config.vocab_size, config.embedding_dimension, padding_idx=PAD_ID)
        self.position_embedding = nn.Embedding(config.max_sequence_length, config.embedding_dimension)

        encoder_layer = nn.TransformerEncoderLayer(
            d_model=config.embedding_dimension,
            nhead=config.num_heads,
            dim_feedforward=config.feed_forward_dimension,
            dropout=config.dropout,
            batch_first=True,
        )
        self.transformer = nn.TransformerEncoder(encoder_layer, num_layers=config.num_layers)

    def forward(self, batch: SemanticBatch) -> torch.Tensor:
        """`url_embedding`, `[batch_size, embedding_dimension]` — the
        `<cls>` position's final hidden state for every sequence in the
        batch."""
        batch_size, sequence_length = batch.input_ids.shape
        positions = torch.arange(sequence_length, device=batch.input_ids.device).unsqueeze(0).expand(batch_size, sequence_length)

        hidden = self.token_embedding(batch.input_ids) + self.position_embedding(positions)
        # `src_key_padding_mask` expects True where a position should be
        # *ignored* — the inverse of our own True-means-real convention.
        key_padding_mask = ~batch.attention_mask
        encoded: torch.Tensor = self.transformer(hidden, src_key_padding_mask=key_padding_mask)

        return encoded[:, 0, :]
