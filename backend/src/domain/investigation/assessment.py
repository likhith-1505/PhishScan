"""When an investigation has too little evidence to be assessed at all.

The rule this encodes is a single asymmetry:

    No evidence is not the same as no problem.

A target whose providers all failed or returned nothing has not been examined
and found clean — it has not been examined. Reporting it as `LEGITIMATE`
turns an outage, an NXDOMAIN, or a parked domain into a clean bill of health,
which is the most consequential thing this product can get wrong.

The asymmetry matters and is deliberate: absence of evidence blocks only the
*reassuring* verdict. It never creates or strengthens an adverse one. A
provider failing must not be able to make a target look malicious, so
`SUSPICIOUS` and `PHISHING` pass through untouched — those verdicts rest on
the URL's own lexical properties, which are available whether or not any
provider answered.

Deliberately not a confidence threshold. This asks whether any evidence was
collected, which is a fact about the run, not a judgement about how sure a
model is. Model uncertainty is a separate problem and is not solved here.
"""

from __future__ import annotations

from domain.investigation.enums import Classification, RiskCategory

INSUFFICIENT_EVIDENCE_SUMMARY = (
    "No infrastructure evidence could be collected for {hostname}, so it has not been assessed. "
    "This is not a clean result — see provider status for what was unavailable."
)


def is_assessable(evidence_coverage: float) -> bool:
    """Whether enough was observed to support any verdict at all.

    The bar is deliberately the lowest one that means anything: *some*
    provider returned usable evidence about this target. One provider failing
    is not enough to make a target unassessable — DNS, RDAP and ASN
    succeeding while certificate transparency is down still describes real
    infrastructure, and `evidence_coverage` reflects that at 60 rather than 0.

    `evidence_coverage` is computed in `services/investigation/orchestrator.py`
    as an equal share per provider that returned usable data, so zero means
    every one of them failed or had nothing.
    """
    return evidence_coverage > 0


def apply_evidence_floor(
    classification: Classification,
    risk_category: RiskCategory,
    evidence_coverage: float,
) -> tuple[Classification, RiskCategory]:
    """Downgrade a clean verdict to "unassessed" when nothing was observed.

    Returns the pair unchanged in every other case, including when the
    detectors reached an adverse verdict on no infrastructure evidence — a
    hostname that looks like a phishing lure is still worth reporting as one
    whether or not it resolves.
    """
    if is_assessable(evidence_coverage):
        return classification, risk_category
    if classification is not Classification.LEGITIMATE:
        return classification, risk_category
    return Classification.INSUFFICIENT_EVIDENCE, RiskCategory.UNASSESSED
