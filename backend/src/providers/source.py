"""Source-attribution metadata attached to every provider result.

Not itself a domain-model concept — it exists at the boundary where an
external (or mock) provider's data enters the system, so that findings,
explanations, and reports can later distinguish *observed* evidence by
where it came from and when it was retrieved, rather than treating all
enrichment as a single undifferentiated blob.

Deliberately minimal: no request URLs, headers, or other internal details
are captured here — see `api/schemas/investigation.py` for the boundary
that decides what reaches the frontend, none of which is this.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict


class EnrichmentSource(BaseModel):
    model_config = ConfigDict(frozen=True)

    provider: str
    """A short, stable identifier — e.g. "dns_resolver", "crt_sh", "mock_rdap"."""

    retrieved_at: datetime
