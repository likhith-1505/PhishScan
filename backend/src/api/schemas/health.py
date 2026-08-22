from __future__ import annotations

from pydantic import BaseModel, ConfigDict
from pydantic.alias_generators import to_camel


class HealthResponse(BaseModel):
    # camelCase on the wire, matching every other schema in `api/schemas/`.
    # This response had no multi-word field until `enrichment_mode`, so the
    # inconsistency had never surfaced.
    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True)

    status: str
    environment: str
    version: str
    enrichment_mode: str
    """"mock" or "real" — whether the infrastructure evidence this service
    produces is fabricated or genuinely observed. Exposed because it is
    otherwise invisible from outside the process: a mock-mode deployment
    answers every request perfectly well, and a caller that only knows "the
    backend is reachable" has no way to tell that the DNS, registration, and
    certificate data it is being handed was invented. See
    `enrichmentProvenance` on each investigation for the per-result
    equivalent, which is derived from what actually ran rather than from
    configuration."""
