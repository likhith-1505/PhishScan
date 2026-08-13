"""The `NormalizedUrl` domain model.

Produced by `services.investigation.url_normalization`, never constructed
by hand outside of tests — see that module for the actual validation and
normalization rules.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class NormalizedUrl(BaseModel):
    """A validated, canonicalized investigation target.

    `canonical` is what the rest of the pipeline should key off of and
    display as "the URL under investigation" — it has no fragment, a
    lowercased hostname, and no default port, but otherwise preserves the
    original path and query rather than guessing at what's "safe" to drop.
    """

    model_config = ConfigDict(frozen=True)

    original: str
    scheme: str
    hostname: str
    port: int | None
    path: str
    query: str | None
    canonical: str
