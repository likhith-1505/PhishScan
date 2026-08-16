"""Re-exports `ml.seeding.seed_everything`.

Seeding has no URL/semantic-specific knowledge, so it lives as shared
top-of-`ml/` infrastructure (`ml/seeding.py`) rather than being duplicated
here or imported from `ml.graphsage` — the latter would be exactly the kind
of small, avoidable coupling to the graph branch this package is meant to
stay free of (see this package's `__init__.py`).
"""

from __future__ import annotations

from ml.seeding import seed_everything

__all__ = ["seed_everything"]
