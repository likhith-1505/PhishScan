"""Package-wide structural guard: `ml/semantic/` must not import
`ml.graphsage`, `providers`, `services.enrichment`, or
`services.investigation.orchestrator` — except the two narrow, documented
exceptions this milestone's spec explicitly requires:

- `services.investigation.url_normalization` (a pure string function,
  reused rather than reimplemented) — allowed anywhere in the package.
- `ml.graphsage.metrics` / `ml.graphsage.threshold` (generic,
  label/probability-only evaluation utilities) — allowed **only** in
  `experiment.py`, and only those two submodules.

This is an AST walk over the actual, installed source tree, not a
hand-maintained list — it fails the moment a new import violates the
boundary, the same technique `tests/ml/test_leakage_policy.py` uses for
`.severity`.
"""

from __future__ import annotations

import ast
import importlib
import pkgutil
from pathlib import Path

import ml.semantic

_ALLOWED_EVERYWHERE = {"services.investigation.url_normalization"}
_ALLOWED_ONLY_IN = {
    "ml.graphsage.metrics": {"experiment"},
    "ml.graphsage.threshold": {"experiment"},
}
_FORBIDDEN_PREFIXES = ("ml.graphsage", "providers", "services.enrichment", "services.investigation.orchestrator")


def _module_names() -> list[str]:
    package_dir = Path(ml.semantic.__file__).parent
    return [
        module_info.name
        for module_info in pkgutil.walk_packages([str(package_dir)], prefix="")
        if not module_info.ispkg
    ]


def _imported_module_names(source: str) -> set[str]:
    tree = ast.parse(source)
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


class TestArchitecturalIsolation:
    def test_no_semantic_module_imports_a_forbidden_package_outside_documented_exceptions(self) -> None:
        for module_name in _module_names():
            module = importlib.import_module(f"ml.semantic.{module_name}")
            source = Path(module.__file__).read_text()  # type: ignore[arg-type]
            imported = _imported_module_names(source)

            for name in imported:
                if name in _ALLOWED_EVERYWHERE:
                    continue
                if name in _ALLOWED_ONLY_IN:
                    assert module_name in _ALLOWED_ONLY_IN[name], (
                        f"ml.semantic.{module_name} imports {name!r}, only allowed in {_ALLOWED_ONLY_IN[name]}"
                    )
                    continue
                for forbidden in _FORBIDDEN_PREFIXES:
                    assert not name.startswith(forbidden), (
                        f"ml.semantic.{module_name} imports {name!r}, which starts with forbidden prefix {forbidden!r}"
                    )
