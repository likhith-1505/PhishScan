"""CPU timing measurements for the semantic pipeline — tokenization,
encoding, classification, single-target and batch inference, measured
independently of any infrastructure-enrichment latency (this branch never
performs any). Measurements, not thresholds — see
`tests/ml/test_performance.py`'s docstring for why nothing here is
asserted as a pass/fail latency budget. Numbers observed during
development are recorded in `backend/README.md`'s semantic Transformer
section.
"""

from __future__ import annotations

import time

import torch

from ml.semantic.classifier import SemanticOnlyModel
from ml.semantic.inference import SemanticUrlInferenceService
from ml.semantic.input import SemanticInputBuilder
from ml.semantic.model import SemanticEncoderConfig
from ml.semantic.seeding import seed_everything
from ml.semantic.tokenizer import CharTokenizer, CharTokenizerConfig

_URL = "https://shop.example.com/products/item-42?ref=homepage"


class TestSemanticCPUTimings:
    def test_tokenization_and_batch_build_timing(self) -> None:
        config = CharTokenizerConfig(max_sequence_length=256)
        tokenizer = CharTokenizer(config)
        builder = SemanticInputBuilder(config)

        started = time.perf_counter()
        tokenized = [tokenizer.encode(_URL) for _ in range(50)]
        tokenize_ms = (time.perf_counter() - started) * 1000

        started = time.perf_counter()
        batch = builder.build(tokenized)
        build_ms = (time.perf_counter() - started) * 1000

        print(f"\n[50 URLs] tokenize={tokenize_ms:.3f}ms batch_build={build_ms:.3f}ms")
        assert batch.input_ids.shape[0] == 50

    def test_encoding_and_classification_timing(self) -> None:
        seed_everything(1)
        config = SemanticEncoderConfig(max_sequence_length=256, embedding_dimension=64, num_heads=4, num_layers=2, feed_forward_dimension=128)
        model = SemanticOnlyModel(config)
        model.eval()

        tokenizer_config = CharTokenizerConfig(max_sequence_length=256)
        tokenizer = CharTokenizer(tokenizer_config)
        builder = SemanticInputBuilder(tokenizer_config)
        batch = builder.build([tokenizer.encode(_URL)])

        started = time.perf_counter()
        with torch.no_grad():
            model.encoder(batch)
        encode_ms = (time.perf_counter() - started) * 1000

        started = time.perf_counter()
        model.predict_proba(batch)
        classify_ms = (time.perf_counter() - started) * 1000

        print(f"\n[single URL, default config] encode={encode_ms:.3f}ms classify(full forward)={classify_ms:.3f}ms")

    def test_single_target_inference_latency(self) -> None:
        service = SemanticUrlInferenceService(encoder_config=SemanticEncoderConfig(seed=1))

        started = time.perf_counter()
        result = service.predict(_URL)
        elapsed_ms = (time.perf_counter() - started) * 1000

        print(f"\n[single-target inference] probability={result.semantic_probability:.4f} latency={elapsed_ms:.3f}ms")
        assert 0.0 <= result.semantic_probability <= 1.0

    def test_batch_inference_latency(self) -> None:
        seed_everything(1)
        config = SemanticEncoderConfig(max_sequence_length=128, embedding_dimension=32, num_heads=4, num_layers=2, feed_forward_dimension=64)
        model = SemanticOnlyModel(config)
        model.eval()

        tokenizer_config = CharTokenizerConfig(max_sequence_length=128)
        tokenizer = CharTokenizer(tokenizer_config)
        builder = SemanticInputBuilder(tokenizer_config)
        batch = builder.build([tokenizer.encode(f"{_URL}&i={i}") for i in range(32)])

        started = time.perf_counter()
        model.predict_proba(batch)
        elapsed_ms = (time.perf_counter() - started) * 1000

        print(f"\n[batch of 32] latency={elapsed_ms:.3f}ms ({elapsed_ms / 32:.3f}ms/URL)")
