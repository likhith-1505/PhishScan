"""The Finding/Evidence domain model.

`Evidence` is an observed fact; `Finding` is a curated conclusion built from
one or more pieces of evidence. Keep them separate — a finding without at
least the evidence that produced it is not trustworthy, and a UI should
always be able to show "why do you think that" for any finding on screen.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from domain.findings.enums import Severity


class Evidence(BaseModel):
    """A single observed fact — never a judgment.

    `source` identifies where the observation came from (e.g. "dns",
    "rdap", "crt_sh", "asn", "url_semantics", "graph", "model") so a reader
    can trace a claim back to the system that produced it.
    """

    model_config = ConfigDict(frozen=True)

    type: str
    label: str
    value: str
    source: str | None = None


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
