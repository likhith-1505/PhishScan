"""Infrastructure graph domain model.

Kept generic enough to be rendered by a React Flow-style graph on the
frontend later: nodes and edges carry a typed `type`/`metadata` bag rather
than a fixed set of per-type columns, so new node/edge types can be added
without a migration.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from domain.infrastructure.enums import EdgeType, NodeType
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


class InfrastructureEdge(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    source: str
    target: str
    type: EdgeType
    metadata: dict[str, Any] = Field(default_factory=dict)
    first_seen: datetime | None = None
    last_seen: datetime | None = None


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
