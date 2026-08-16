"""Reproducibility: one function to seed every source of randomness this
package touches.

Limitations, stated plainly rather than implied: this gives you
run-to-run determinism on the *same* machine, OS, PyTorch build, and
thread count. It does not claim bit-identical results across different
hardware, different PyTorch/BLAS builds, or different CPU thread counts —
floating-point reduction order can differ across those, which is a
property of IEEE 754 floating point and parallel reduction, not something
a seed can fix. Where exact reproducibility genuinely matters (the
save/load round-trip test, the deterministic-sampling tests), the tests
pin every seed explicitly and run single-threaded.
"""

from __future__ import annotations

import random


def seed_everything(seed: int) -> None:
    """Seed Python's `random`, NumPy (if importable), and PyTorch (if
    importable) with the same `seed`. Safe to call even if a dependency
    isn't installed in a given environment — each is best-effort.
    """
    random.seed(seed)

    try:
        import numpy as np
    except ImportError:
        pass
    else:
        np.random.seed(seed)

    try:
        import torch
    except ImportError:
        pass
    else:
        torch.manual_seed(seed)
        # CPU execution is mandatory for this project (see backend/README.md)
        # — no CUDA seeding needed, but harmless to call if it were present.
        if torch.cuda.is_available():
            torch.cuda.manual_seed_all(seed)
