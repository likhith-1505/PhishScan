from __future__ import annotations

import ast
import inspect

import torch

from ml.semantic import classifier as classifier_module
from ml.semantic.classifier import SemanticOnlyModel
from ml.semantic.input import SemanticInputBuilder
from ml.semantic.model import SemanticEncoderConfig
from ml.semantic.seeding import seed_everything
from ml.semantic.tokenizer import CharTokenizer, CharTokenizerConfig


def _batch(urls: list[str]):  # type: ignore[no-untyped-def]
    config = CharTokenizerConfig(max_sequence_length=32)
    tokenizer = CharTokenizer(config)
    return SemanticInputBuilder(config).build([tokenizer.encode(u) for u in urls])


class TestSemanticOnlyModelShape:
    def test_forward_returns_a_scalar_logit_per_sample(self) -> None:
        seed_everything(1)
        config = SemanticEncoderConfig(max_sequence_length=32, embedding_dimension=8, num_heads=2, num_layers=1, feed_forward_dimension=16)
        model = SemanticOnlyModel(config)
        model.eval()

        batch = _batch(["https://a.example", "https://b.example"])
        with torch.no_grad():
            logits = model.forward(batch)

        assert logits.shape == (2,)

    def test_predict_proba_is_in_zero_one(self) -> None:
        seed_everything(1)
        config = SemanticEncoderConfig(max_sequence_length=32, embedding_dimension=8, num_heads=2, num_layers=1, feed_forward_dimension=16)
        model = SemanticOnlyModel(config)

        batch = _batch(["https://a.example"])
        probabilities = model.predict_proba(batch)

        assert probabilities.shape == (1,)
        assert 0.0 <= float(probabilities[0].item()) <= 1.0

    def test_runs_on_cpu_only(self) -> None:
        seed_everything(1)
        config = SemanticEncoderConfig(max_sequence_length=16, embedding_dimension=8, num_heads=2, num_layers=1, feed_forward_dimension=16)
        model = SemanticOnlyModel(config)
        for param in model.parameters():
            assert param.device.type == "cpu"


class TestSemanticOnlyIsolation:
    def test_module_code_never_names_a_graph_or_infrastructure_identifier(self) -> None:
        """Structural guard over actual *code* (imports, names, attribute
        access) — not the module's own docstring, which legitimately
        discusses these terms in prose. classifier.py must never grow a
        real dependency on graph/infrastructure signals — its only input
        is the semantic url_embedding."""
        tree = ast.parse(inspect.getsource(classifier_module))
        forbidden_terms = ("graphsage", "infrastructure", "graph_context", "dns", "rdap", "asn", "certificate", "registrar", "nameserver")

        identifiers: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                identifiers.append(node.id)
            elif isinstance(node, ast.Attribute):
                identifiers.append(node.attr)
            elif isinstance(node, ast.Import):
                identifiers.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                identifiers.append(node.module)

        lowered_identifiers = [identifier.lower() for identifier in identifiers]
        for term in forbidden_terms:
            assert not any(term in identifier for identifier in lowered_identifiers), (
                f"classifier.py's actual code (not docstrings) references an identifier containing {term!r}"
            )

    def test_never_reads_the_label_attribute(self) -> None:
        source = inspect.getsource(classifier_module)
        tree = ast.parse(source)
        label_accesses = [node for node in ast.walk(tree) if isinstance(node, ast.Attribute) and node.attr == "label"]
        assert label_accesses == []

    def test_forward_signature_accepts_only_a_semantic_batch(self) -> None:
        tree = ast.parse(inspect.getsource(classifier_module))
        forward_defs = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef) and node.name == "forward" and any(a.arg == "batch" for a in node.args.args)
        ]
        assert len(forward_defs) >= 1
        for node in forward_defs:
            arg_names = {a.arg for a in node.args.args}
            assert arg_names == {"self", "batch"}
