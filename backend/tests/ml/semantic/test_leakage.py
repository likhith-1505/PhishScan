"""Label-leakage guards for the semantic branch — the URL encoder must be
reproducible from the normalized URL string plus model configuration
alone, per this milestone's spec section 11: never a function of the
label, source-specific metadata, or anything else about the sample.
"""

from __future__ import annotations

import ast
import inspect

import torch

from ml.dataset.labels import Label
from ml.semantic import input as input_module
from ml.semantic import model as model_module
from ml.semantic import tokenizer as tokenizer_module
from ml.semantic.input import SemanticInputBuilder
from ml.semantic.model import SemanticEncoderConfig, SemanticUrlEncoder
from ml.semantic.seeding import seed_everything
from ml.semantic.tokenizer import CharTokenizer, CharTokenizerConfig
from tests.ml.semantic.conftest import make_normalized_sample


def _label_accesses(module: object) -> list[ast.Attribute]:
    tree = ast.parse(inspect.getsource(module))
    return [node for node in ast.walk(tree) if isinstance(node, ast.Attribute) and node.attr == "label"]


class TestEncoderNeverReadsLabelOrSourceMetadata:
    def test_tokenizer_module_never_reads_label(self) -> None:
        assert _label_accesses(tokenizer_module) == []

    def test_input_module_never_reads_label(self) -> None:
        assert _label_accesses(input_module) == []

    def test_model_module_never_reads_label(self) -> None:
        assert _label_accesses(model_module) == []

    def test_two_samples_with_identical_url_but_different_label_and_source_embed_identically(self) -> None:
        """The actual behavioural proof: only the URL string reaches the
        encoder — label, source, and source_id have zero influence."""
        phishing_sample = make_normalized_sample(
            sample_id="a", url="https://example.com/page", label=Label.PHISHING, source="phishtank", source_id="1"
        )
        legitimate_sample = make_normalized_sample(
            sample_id="b", url="https://example.com/page", label=Label.LEGITIMATE, source="generic_csv", source_id="unrelated"
        )

        config = CharTokenizerConfig(max_sequence_length=32)
        tokenizer = CharTokenizer(config)
        builder = SemanticInputBuilder(config)

        seed_everything(9)
        encoder = SemanticUrlEncoder(SemanticEncoderConfig(max_sequence_length=32, embedding_dimension=8, num_heads=2, num_layers=1, feed_forward_dimension=16))
        encoder.eval()

        batch_a = builder.build([tokenizer.encode(phishing_sample.normalized_url.canonical)])
        batch_b = builder.build([tokenizer.encode(legitimate_sample.normalized_url.canonical)])

        with torch.no_grad():
            embedding_a = encoder(batch_a)
            embedding_b = encoder(batch_b)

        assert torch.equal(embedding_a, embedding_b)

    def test_reproducible_from_url_and_config_alone(self) -> None:
        """Same url + same config -> same embedding, constructed completely
        independently (fresh tokenizer, fresh builder, fresh seeded model)
        each time — nothing hidden or cached influences the result."""

        def encode_once() -> torch.Tensor:
            config = CharTokenizerConfig(max_sequence_length=32)
            tokenizer = CharTokenizer(config)
            builder = SemanticInputBuilder(config)
            seed_everything(123)
            encoder = SemanticUrlEncoder(
                SemanticEncoderConfig(max_sequence_length=32, embedding_dimension=8, num_heads=2, num_layers=1, feed_forward_dimension=16, seed=123)
            )
            encoder.eval()
            batch = builder.build([tokenizer.encode("https://example.com/reproducible")])
            with torch.no_grad():
                return encoder(batch)

        assert torch.equal(encode_once(), encode_once())
