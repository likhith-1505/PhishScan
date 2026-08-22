"""Enumerations for the investigation aggregate.

Values are lowercase/snake_case on purpose: these are the exact wire values
the PhishScan frontend already expects (see `src/types/investigation.ts` in
the frontend repo). Keep this file and that one in sync by hand — there is
no shared schema source yet.
"""

from __future__ import annotations

from enum import StrEnum


class InvestigationStatus(StrEnum):
    """Lifecycle of an `Investigation` tracking record.

    Distinct from the terminal `status` embedded in an `InvestigationResult`
    payload: this is the job-tracking status (useful once investigations run
    asynchronously), that one is a simpler "is this result usable" signal.
    """

    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class ResultStatus(StrEnum):
    """The `status` field on `InvestigationResult` itself, as the frontend expects it."""

    IDLE = "idle"
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"


class Classification(StrEnum):
    """What the model believes a URL is — coarse, human-facing."""

    LEGITIMATE = "legitimate"
    SUSPICIOUS = "suspicious"
    PHISHING = "phishing"


class RiskCategory(StrEnum):
    """UI risk-scale bucket derived from `risk_score`.

    Ordered least to most severe. These are presentation buckets, not a
    scientifically validated threshold table.
    """

    LOW = "low"
    GUARDED = "guarded"
    SUSPICIOUS = "suspicious"
    HIGH_RISK = "high_risk"
    CRITICAL = "critical"


RISK_CATEGORY_ORDER: tuple[RiskCategory, ...] = (
    RiskCategory.LOW,
    RiskCategory.GUARDED,
    RiskCategory.SUSPICIOUS,
    RiskCategory.HIGH_RISK,
    RiskCategory.CRITICAL,
)


def risk_category_from_score(score: float) -> RiskCategory:
    """Bucket a 0-100 risk score into a `RiskCategory`.

    Mirrors the frontend's `riskCategoryFromScore` thresholds exactly so a
    real backend result and the frontend's own mock generator agree on what
    a given score means.
    """
    if score >= 80:
        return RiskCategory.CRITICAL
    if score >= 60:
        return RiskCategory.HIGH_RISK
    if score >= 40:
        return RiskCategory.SUSPICIOUS
    if score >= 20:
        return RiskCategory.GUARDED
    return RiskCategory.LOW


class SignalSeverity(StrEnum):
    """Severity for raw evidence signals and structured reasons.

    A superset of `RiskCategory` — a signal can also be purely informational.
    """

    INFO = "info"
    LOW = "low"
    SUSPICIOUS = "suspicious"
    HIGH_RISK = "high_risk"
    CRITICAL = "critical"


class GraphContextStrength(StrEnum):
    """How much usable infrastructure context was available.

    A statement about data availability, never about safety — a domain with
    `LIMITED` context is not thereby safer, it is simply less observed.
    """

    LIMITED = "limited"
    MODERATE = "moderate"
    RICH = "rich"


class EnrichmentProvenance(StrEnum):
    """Whether an investigation's infrastructure evidence was really observed.

    Distinct from `InvestigationResult.is_mock`, which is about the
    *detectors* (no trained model is deployed, so that is always true).
    This is about the *evidence*: in `PHISHSCAN_ENRICHMENT_MODE=mock` the
    DNS records, registrar, certificate and ASN are fabricated by
    deterministic simulators, and a fabricated IP must never be presented
    as a resolved one.
    """

    OBSERVED = "observed"
    """Every provider that returned data was a real one."""

    SIMULATED = "simulated"
    """At least one provider that returned data fabricated it."""

    UNKNOWN = "unknown"
    """No provider returned data, or the record predates this field."""


class SignalCategory(StrEnum):
    """What kind of check produced an `EvidenceSignal`."""

    URL_SEMANTICS = "url_semantics"
    INFRASTRUCTURE = "infrastructure"
    CERTIFICATE = "certificate"
    DNS = "dns"
    REPUTATION = "reputation"
