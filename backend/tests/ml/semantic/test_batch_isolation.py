"""Batch isolation and attention-mask correctness — the semantic branch's
counterpart to the GraphSAGE "message passing reaches the target" audit.

Three guarantees, all load-bearing for a fair graph-vs-semantic comparison
and for the "url_embedding is a pure function of the url string" isolation
invariant (see `ml/semantic/__init__.py`):

1. Per-sample encoding (batch of 1 — how every evaluation path in this
   package actually runs) is exactly reproducible run to run.
2. A URL's embedding does not *meaningfully* depend on what other URLs
   share its batch or their order: `encode([url])` and that url's row in
   `encode([other, url, ...])` agree to within float32 epsilon (~1e-6).
   The residual is batched-GEMM rounding, not cross-sequence attention —
   which the mask positive control below shows moves the embedding by
   ~1e-1, five orders of magnitude larger.
3. Padding genuinely cannot influence the pooled `<cls>` representation,
   and a broken mask is *detectable* (positive control: attend the padding
   and watch the embedding move).
"""

from __future__ import annotations

import torch

from ml.semantic.classifier import SemanticOnlyModel
from ml.semantic.input import SemanticBatch, SemanticInputBuilder
from ml.semantic.model import SemanticEncoderConfig, SemanticUrlEncoder
from ml.semantic.seeding import seed_everything
from ml.semantic.tokenizer import CharTokenizer, CharTokenizerConfig

_MSL = 64
_URLS = [
    "https://example.com/login",
    "https://another-site.example/a/b/c/d/e/f/g?ref=deadbeef",
    "z",
    "https://xn--mnchen-3ya.de/konto/verifizieren",
]


def _encoder(seed: int = 0) -> SemanticUrlEncoder:
    seed_everything(seed)
    encoder = SemanticUrlEncoder(
        SemanticEncoderConfig(
            max_sequence_length=_MSL, embedding_dimension=16, num_heads=2, num_layers=2, feed_forward_dimension=32
        )
    )
    encoder.eval()
    return encoder


def _tools() -> tuple[CharTokenizer, SemanticInputBuilder]:
    cfg = CharTokenizerConfig(max_sequence_length=_MSL)
    return CharTokenizer(cfg), SemanticInputBuilder(cfg)


class TestPerSampleDeterminism:
    def test_batch_of_one_is_exactly_reproducible_run_to_run(self) -> None:
        encoder = _encoder()
        tokenizer, builder = _tools()

        def embed_one(url: str) -> torch.Tensor:
            with torch.no_grad():
                out: torch.Tensor = encoder(builder.build([tokenizer.encode(url)]))
            return out[0]

        for url in _URLS:
            first = embed_one(url)
            assert all(torch.equal(first, embed_one(url)) for _ in range(20))


class TestBatchIsolation:
    def test_a_urls_embedding_does_not_meaningfully_depend_on_its_batch(self) -> None:
        encoder = _encoder()
        tokenizer, builder = _tools()

        def embed(urls: list[str]) -> torch.Tensor:
            with torch.no_grad():
                out: torch.Tensor = encoder(builder.build([tokenizer.encode(u) for u in urls]))
            return out

        for target in _URLS:
            solo = embed([target])[0]
            for arrangement in (
                [target] + [u for u in _URLS if u != target],
                [u for u in _URLS if u != target] + [target],
                list(reversed(_URLS)),
                [target, target, target],
            ):
                row = embed(arrangement)[arrangement.index(target)]
                diff = (solo - row).abs().max().item()
                # numerically equivalent — float32 rounding only, nowhere
                # near the ~1e-1 a real cross-sequence leak would produce.
                assert diff < 1e-5, f"{target!r} in batch {arrangement!r}: maxdiff {diff}"

    def test_predict_proba_rows_track_their_solo_predictions_across_shuffles(self) -> None:
        seed_everything(1)
        model = SemanticOnlyModel(
            SemanticEncoderConfig(
                max_sequence_length=_MSL, embedding_dimension=16, num_heads=2, num_layers=2, feed_forward_dimension=32
            )
        )
        model.eval()
        tokenizer, builder = _tools()

        solo = {u: float(model.predict_proba(builder.build([tokenizer.encode(u)]))[0]) for u in _URLS}
        for arrangement in (_URLS, list(reversed(_URLS)), [_URLS[2], _URLS[0], _URLS[3], _URLS[1]]):
            batched = model.predict_proba(builder.build([tokenizer.encode(u) for u in arrangement]))
            for i, u in enumerate(arrangement):
                assert abs(float(batched[i]) - solo[u]) < 1e-6


class TestAttentionMask:
    def test_padding_does_not_influence_cls_and_a_broken_mask_is_detectable(self) -> None:
        encoder = _encoder(2)
        tokenizer, builder = _tools()
        batch = builder.build([tokenizer.encode("https://example.com/login")])

        with torch.no_grad():
            correct = encoder(batch)[0]

        # Positive control: force the encoder to attend the padding by
        # replacing the mask with all-True. The pooled <cls> representation
        # must move — proof the mask is actually doing something.
        unmasked = SemanticBatch(input_ids=batch.input_ids, attention_mask=torch.ones_like(batch.attention_mask))
        with torch.no_grad():
            attended_padding = encoder(unmasked)[0]

        assert not torch.equal(correct, attended_padding)
        assert (correct - attended_padding).abs().max().item() > 1e-3

    def test_trailing_padding_length_does_not_meaningfully_change_the_embedding(self) -> None:
        encoder = _encoder(3)
        tokenizer, builder = _tools()
        short = tokenizer.encode("https://a.example/x")

        with torch.no_grad():
            alone = encoder(builder.build([short]))[0]
            # same row, but the batch now also contains a near-max-length URL
            with_long_sibling = encoder(builder.build([short, tokenizer.encode("a" * (_MSL - 1))]))[0]

        assert torch.allclose(alone, with_long_sibling, atol=1e-5)
