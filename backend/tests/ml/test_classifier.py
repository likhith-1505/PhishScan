from __future__ import annotations

import ast
import inspect

import torch

from ml.graphsage import classifier as classifier_module
from ml.graphsage.classifier import GraphOnlyModel
from ml.graphsage.features import GraphFeatureEncoder
from ml.graphsage.input_builder import GraphSAGEInputBuilder
from ml.graphsage.model import GraphSAGEConfig
from ml.graphsage.seeding import seed_everything
from tests.ml.conftest import REFERENCE_TIME


def _build_input(graph):  # type: ignore[no-untyped-def]
    encoded = GraphFeatureEncoder().encode_graph(graph, REFERENCE_TIME)
    return GraphSAGEInputBuilder().build(encoded)


class TestGraphOnlyModelShape:
    def test_forward_returns_a_scalar_logit(self, simple_graph) -> None:  # type: ignore[no-untyped-def]
        seed_everything(1)
        model = GraphOnlyModel(GraphSAGEConfig(embedding_dimension=8))
        model.eval()
        graph_input = _build_input(simple_graph)
        with torch.no_grad():
            logit = model.forward(graph_input, sample=False)
        assert logit.shape == ()

    def test_predict_proba_is_in_zero_one(self, simple_graph) -> None:  # type: ignore[no-untyped-def]
        seed_everything(1)
        model = GraphOnlyModel(GraphSAGEConfig())
        graph_input = _build_input(simple_graph)
        probability = model.predict_proba(graph_input)
        assert 0.0 <= float(probability.item()) <= 1.0

    def test_runs_on_cpu_only(self, simple_graph) -> None:  # type: ignore[no-untyped-def]
        seed_everything(1)
        model = GraphOnlyModel(GraphSAGEConfig())
        for param in model.parameters():
            assert param.device.type == "cpu"


class TestGraphOnlyIsolation:
    def test_module_code_never_names_a_lexical_or_transformer_identifier(self) -> None:
        """Structural guard over actual *code* (imports, names, attribute
        access) — not the module's own docstring, which legitimately
        discusses these terms in prose. `classifier.py` must never grow a
        real dependency on URL lexical features, page content, or a
        Transformer/semantic embedding — its only input is the GraphSAGE
        target embedding."""
        tree = ast.parse(inspect.getsource(classifier_module))
        forbidden_terms = ("lexical", "transformer", "url_feature", "page_content", "semantic_embedding")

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

    def test_forward_signature_accepts_only_a_graph_sage_input(self) -> None:
        """AST-level check: `GraphOnlyModel.forward` takes exactly
        `graph_input`, `sample`, `generator` — never a second feature
        source."""
        tree = ast.parse(inspect.getsource(classifier_module))
        forward_defs = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef) and node.name == "forward" and any(a.arg == "graph_input" for a in node.args.args)
        ]
        assert len(forward_defs) == 1
        arg_names = {a.arg for a in forward_defs[0].args.args} | {a.arg for a in forward_defs[0].args.kwonlyargs}
        assert arg_names == {"self", "graph_input", "sample", "generator"}

    def test_never_reads_the_label_attribute(self) -> None:
        source = inspect.getsource(classifier_module)
        tree = ast.parse(source)
        label_accesses = [node for node in ast.walk(tree) if isinstance(node, ast.Attribute) and node.attr == "label"]
        assert label_accesses == []
