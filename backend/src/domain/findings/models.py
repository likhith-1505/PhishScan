"""The Finding/Evidence domain model.

`Evidence` is an observed fact; `Finding` is a curated conclusion built from
one or more pieces of evidence. Keep them separate — a finding without at
least the evidence that produced it is not trustworthy, and a UI should
always be able to show "why do you think that" for any finding on screen.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from domain.findings.enums import Severity


class Evidence(BaseModel):
    """A single observed fact — never a judgment.

    `source` identifies where the observation came from — normalized to the
    same vocabulary the infrastructure graph uses (`"dns"`, `"rdap"`,
    `"certificate_transparency"`, `"asn"`, `"target"`,
    `"derived-from-observation"`) wherever an evidence item genuinely comes
    from one of those providers, plus two evidence-only sources that aren't
    provider calls at all: `"url_semantics"` (the URL-structure analyzer)
    and `"model"` (a statement about the system itself, e.g. "no findings").
    Never invented to force a fit with the graph vocabulary — see
    `services/findings/engine.py`.

    `entity_id`/`relationship_id` cross-reference this evidence to the
    specific `InfrastructureNode`/`InfrastructureEdge` id it's actually
    about, when — and only when — a real graph entity backs it; both are
    `None` for evidence that doesn't correspond to a graph entity (e.g. a
    URL-semantics observation about the hostname string itself). This is
    the smallest extension that makes the evidence chain (finding → evidence
    → graph entity → source → timestamp) navigable: no `first_seen`/
    `last_seen` are duplicated here — once `entity_id`/`relationship_id`
    identifies the graph entity, its own `first_seen`/`last_seen` already
    carry that range; duplicating it here would let the two silently drift.
    `observed_at` is the one additional timestamp evidence needs of its own
    (a point-in-time provider observation, not a range), populated only
    from a real provider timestamp already available where this evidence
    was assembled — never backfilled from investigation-submission time.
    """

    model_config = ConfigDict(frozen=True)

    id: str | None = None
    type: str
    label: str
    value: str
    source: str | None = None
    observed_at: datetime | None = None
    entity_id: str | None = None
    relationship_id: str | None = None


class Finding(BaseModel):
    """A curated, human-facing finding — the unit a "Key Findings" UI renders.

    Distinct from a raw evidence signal: a finding is assembled by
    `services.findings.FindingEngine` from one or more `Evidence` items plus
    an explanation of why it matters and what to do about it.
    """

    model_config = ConfigDict(frozen=True)

    id: str
    severity: Severity
    title: str
    description: str
    evidence: list[Evidence] = Field(default_factory=list)
    why_it_matters: str
    recommendation: str
