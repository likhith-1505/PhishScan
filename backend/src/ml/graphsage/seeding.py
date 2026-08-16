"""Re-exports `ml.seeding.seed_everything` for backward compatibility.

The implementation moved to `ml/seeding.py` when the semantic URL branch
was added (`ml/semantic/`) — seeding has no graph-specific knowledge, so it
became shared top-of-`ml/` infrastructure rather than something owned by
the GraphSAGE package specifically. This module still exists, unchanged as
an import path, because every test and trainer in `ml/graphsage/` was
already written against `from ml.graphsage.seeding import seed_everything`;
there is exactly one implementation, not two.
"""

from __future__ import annotations

from ml.seeding import seed_everything

__all__ = ["seed_everything"]
