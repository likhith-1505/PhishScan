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

    INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    """No infrastructure evidence was collected, so no assessment was made.

    Deliberately not a fourth point on a scale between legitimate and
    phishing — it is the absence of a verdict, not a weak one. See
    `domain/investigation/assessment.py` for when it applies and why it can
    only ever replace `LEGITIMATE`.
    """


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

    UNASSESSED = "unassessed"
    """Not a point on the scale above.

    Every other member answers "how severe is this"; this one says the
    question was never answerable, because nothing was observed to answer it
    with. It is deliberately excluded from `RISK_CATEGORY_ORDER` — an
    unassessed target does not sit above or below a low-risk one, and any
    comparison that placed it on the scale would be asserting something the
    evidence does not support.
    """


RISK_CATEGORY_ORDER: tuple[RiskCategory, ...] = (
    RiskCategory.LOW,
    RiskCategory.GUARDED,
    RiskCategory.SUSPICIOUS,
    RiskCategory.HIGH_RISK,
    RiskCategory.CRITICAL,
)
"""The severity scale, least to most severe. `UNASSESSED` is absent on
purpose — see its docstring."""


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


class GraphEvaluationState(StrEnum):
    """Whether there was any observed infrastructure for the graph detector to assess.

    Separate from both the graph score and `GraphContextStrength`, and it
    answers a different question from either:

      * `GraphEvaluationState` — was there anything to evaluate?
      * `GraphContextStrength` — how much was there?
      * graph score — what did evaluating it find?

    A score of `0.0` is ambiguous on its own, which is why this exists. It
    means "assessed, and nothing raised the score" for a domain whose DNS,
    RDAP, TLS and CT all answered, and it equally means "there was nothing to
    assess" for a domain whose providers all failed — the graph then holds
    only the submitted target. Those are opposite epistemic situations
    reported by one number, and the second must never read as the first.

    Deliberately *not* a confidence, a probability or a percentage: it is a
    statement about evidence availability. And deliberately not a safety
    signal — `NO_OBSERVED_INFRASTRUCTURE` is neither reassuring nor adverse.
    """

    EVALUATED = "evaluated"
    """The graph carried at least one observed entity beyond the submitted
    target, so the structural rules had something to run against. The score is
    then a real finding about that infrastructure, `0.0` included."""

    NO_OBSERVED_INFRASTRUCTURE = "no_observed_infrastructure"
    """The graph was built successfully but holds only the target node: no
    provider contributed an IP, ASN, registrar, nameserver or certificate. The
    score is `0.0` because nothing was assessed, not because the assessment
    came back clean.

    There is deliberately no third "graph construction failed" state.
    `GraphBuilder.build` always returns a graph containing at least the
    subject node and has no failure path — a genuine exception fails the whole
    investigation rather than yielding a graph-less result — so such a state
    would be unreachable, and an enum member that can never be produced is
    worse than absent."""


class EnrichmentProvenance(StrEnum):
    """Whether an investigation's infrastructure evidence was really observed.

    The authoritative answer to that question, and the only one — derived from
    the identity of the provider that actually returned each result, never from
    configuration. A fabricated IP must never be presented as a resolved one.

    Distinct from `ModelStatus`, which is about the *detectors*. The production
    data path has no simulated providers wired into it at all (the simulators
    live in `tests/fixtures/simulated/` and are reachable only from tests), so
    a real deployment reports `OBSERVED` whenever any provider returned data.
    `SIMULATED` remains in the vocabulary because the field must be able to say
    so if that ever stops being true — a provenance field that cannot express
    "this was fabricated" is not a provenance field.
    """

    OBSERVED = "observed"
    """Every provider that returned data was a real one."""

    SIMULATED = "simulated"
    """At least one provider that returned data fabricated it."""

    UNKNOWN = "unknown"
    """No provider returned data, or the record predates this field."""


class ModelStatus(StrEnum):
    """Whether the assessment came from a validated production model.

    Today this is always `EXPERIMENTAL`: the semantic, graph and fusion
    detectors in this build are heuristic and no trained fused detector has
    been validated and deployed. `PRODUCTION` exists so the contract does not
    have to change the day one ships.

    This is a statement about the **detector**, and is deliberately separate
    from `EnrichmentProvenance`, which is a statement about the **evidence**.
    The two used to be entangled in a single `is_mock` boolean that was
    hardcoded `True` on every response — so a real investigation, running real
    providers against real infrastructure, reported itself as mock. Splitting
    them means neither question can be answered by accident: whether the model
    is validated has nothing to do with whether DNS actually resolved.
    """

    EXPERIMENTAL = "experimental"
    PRODUCTION = "production"


class SignalCategory(StrEnum):
    """What kind of check produced an `EvidenceSignal`."""

    URL_SEMANTICS = "url_semantics"
    INFRASTRUCTURE = "infrastructure"
    CERTIFICATE = "certificate"
    DNS = "dns"
    REPUTATION = "reputation"
