"""Infrastructure graph domain model.

Kept generic enough to be rendered by a React Flow-style graph on the
frontend later: nodes and edges carry a typed `type`/`metadata` bag rather
than a fixed set of per-type columns, so new node/edge types can be added
without a migration.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from domain.infrastructure.enums import EdgeType, NodeType
from domain.infrastructure.provenance import EvidenceProvenance
from domain.investigation.enums import RiskCategory, SignalSeverity


class InfrastructureNode(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    type: NodeType
    label: str
    metadata: dict[str, Any] = Field(default_factory=dict)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    is_subject: bool = False
    severity: SignalSeverity | None = None
    provenance: EvidenceProvenance
    """Where this node's evidence came from, which provider supplied it, and
    whether it was really observed — see `domain/infrastructure/provenance.py`.
    Required, with no default: a node whose origin cannot be stated is a node
    that must not be built.
    """

    @property
    def evidence_source(self) -> str:
        """The evidence *category* ("dns", "rdap", ...), for callers that only
        need to group by where evidence came from. Named `evidence_source`,
        not `source`, to avoid colliding with `InfrastructureEdge.source`
        (a node id) below — see that class's docstring."""
        return self.provenance.source.value

    @model_validator(mode="before")
    @classmethod
    def _upgrade_legacy_record(cls, data: Any) -> Any:
        """Accept records persisted before `provenance` existed.

        Deliberately narrow: it fires only when the *old* key is present and
        the new one is absent, which is true of stored documents and never of
        anything this build constructs (`evidence_source` is now a read-only
        property, so it is not serialized). New code therefore still cannot
        omit `provenance` — the field stays required, and this is a migration
        path rather than a default.
        """
        if isinstance(data, dict) and "provenance" not in data and "evidence_source" in data:
            legacy_source = data.get("evidence_source")
            data = {**data, "provenance": EvidenceProvenance.legacy(str(legacy_source or "dns"))}
        return data



class InfrastructureEdge(BaseModel):
    """`source`/`target` are node ids (this edge's topological endpoints) —
    unrelated to `evidence_source` below, which is *where the evidence for
    this relationship came from*. Two different concepts that would collide
    under the single name "source"; kept explicitly distinct rather than
    overloading one field.
    """

    model_config = ConfigDict(frozen=True)

    id: str
    source: str
    target: str
    type: EdgeType
    metadata: dict[str, Any] = Field(default_factory=dict)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    provenance: EvidenceProvenance
    """Where the evidence for this *relationship* came from. Required for the
    same reason it is on nodes: an unattributable edge is an assertion the
    data does not support. A relationship computed by comparing separately-
    observed facts (`STRUCTURALLY_IDENTICAL_TO`) carries the `derived` source
    and status rather than borrowing the provider's."""

    @property
    def evidence_source(self) -> str:
        return self.provenance.source.value

    @model_validator(mode="before")
    @classmethod
    def _upgrade_legacy_record(cls, data: Any) -> Any:
        """Accept records persisted before `provenance` existed.

        Deliberately narrow: it fires only when the *old* key is present and
        the new one is absent, which is true of stored documents and never of
        anything this build constructs (`evidence_source` is now a read-only
        property, so it is not serialized). New code therefore still cannot
        omit `provenance` — the field stays required, and this is a migration
        path rather than a default.
        """
        if isinstance(data, dict) and "provenance" not in data and "evidence_source" in data:
            legacy_source = data.get("evidence_source")
            data = {**data, "provenance": EvidenceProvenance.legacy(str(legacy_source or "dns"))}
        return data



class InfrastructureGraph(BaseModel):
    model_config = ConfigDict(frozen=True)

    nodes: list[InfrastructureNode] = Field(default_factory=list)
    edges: list[InfrastructureEdge] = Field(default_factory=list)


class CertificateInfo(BaseModel):
    model_config = ConfigDict(frozen=True)

    issuer: str
    subject: str
    valid_from: datetime
    valid_to: datetime
    serial_number: str
    is_self_signed: bool
    days_until_expiry: int


class DnsRecord(BaseModel):
    """`type` is a plain string rather than an enum — DNS record types are an open, well-known set."""

    model_config = ConfigDict(frozen=True)

    type: str  # "A" | "AAAA" | "MX" | "TXT" | "NS" | "CNAME"
    value: str
    ttl: int


class RelatedDomain(BaseModel):
    model_config = ConfigDict(frozen=True)

    domain: str
    relation: EdgeType
    risk_category: RiskCategory
