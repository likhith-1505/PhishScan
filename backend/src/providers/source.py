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

# Every provider identity that fabricates its data instead of observing it.
# Kept as an explicit set rather than a "mock_" prefix rule so that adding a
# simulator without registering it here is a visible omission rather than a
# silent one that lets fabricated infrastructure be reported as observed.
SIMULATED_PROVIDERS: frozenset[str] = frozenset(
    {"mock_dns", "mock_rdap", "mock_ct", "mock_asn", "mock_tls"}
)


def is_simulated_provider(provider: str) -> bool:
    """True when `provider` fabricates its results (see `SIMULATED_PROVIDERS`)."""
    return provider in SIMULATED_PROVIDERS


class EnrichmentSource(BaseModel):
    model_config = ConfigDict(frozen=True)

    provider: str
    """A short, stable identifier — e.g. "dns_resolver", "crt_sh", "mock_rdap"."""

    retrieved_at: datetime
