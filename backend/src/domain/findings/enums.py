"""Severity vocabulary for `Finding`s.

Deliberately distinct from `domain.investigation.enums.SignalSeverity`
(findings use "medium", raw signals use "suspicious") — findings are a
curated, human-facing summary, not a raw signal feed.
"""

from __future__ import annotations

from enum import StrEnum


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
)
