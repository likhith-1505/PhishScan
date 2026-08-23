from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict
from pydantic.alias_generators import to_camel


class HealthResponse(BaseModel):
    # camelCase on the wire, matching every other schema in `api/schemas/`.
    # This response had no multi-word field until `enrichment_source`, so the
    # inconsistency had never surfaced.
    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True)

    status: str
    environment: str
    version: str
    enrichment_source: Literal["live_providers"] = "live_providers"
    """There is one enrichment path and it queries live providers. This used
    to be `enrichmentMode: "mock" | "real"`, defaulting to `"mock"` — a
    deployment could serve entirely fabricated infrastructure while answering
    every request perfectly well. The simulated providers now live outside
    `src/` and are not reachable from the shipped application at all."""
    """"mock" or "real" — whether the infrastructure evidence this service
    produces is fabricated or genuinely observed. Exposed because it is
    otherwise invisible from outside the process: a mock-mode deployment
    answers every request perfectly well, and a caller that only knows "the
    backend is reachable" has no way to tell that the DNS, registration, and
    certificate data it is being handed was invented. See
    `enrichmentProvenance` on each investigation for the per-result
    equivalent, which is derived from what actually ran rather than from
    configuration."""
