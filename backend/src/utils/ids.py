"""ID generation helpers.

Centralized so every generated ID looks like the frontend's own mock data
(`inv_...`, `FS-001`, ...) — matching that convention keeps a real backend
result visually indistinguishable from a mock one in the UI, which is the
whole point of the shared contract.
"""

from __future__ import annotations

import secrets


def new_investigation_id() -> str:
    return f"inv_{secrets.token_hex(6)}"


def new_signal_id(prefix: str = "sig") -> str:
    return f"{prefix}_{secrets.token_hex(4)}"


def new_report_id(investigation_id: str) -> str:
    return f"report_{investigation_id}"


def finding_id(sequence: int) -> str:
    """`FS-001`, `FS-002`, ... — sequence is 1-based."""
    return f"FS-{sequence:03d}"
