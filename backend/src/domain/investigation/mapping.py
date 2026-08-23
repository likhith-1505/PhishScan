"""Small, explicit conversions between the risk-category and signal-severity vocabularies.

Kept as named functions rather than inline string juggling so the one
lossy case (`GUARDED` has no `SignalSeverity` equivalent) is visible and
documented in exactly one place.
"""

from __future__ import annotations

from domain.investigation.enums import RiskCategory, SignalSeverity

_RISK_TO_SIGNAL: dict[RiskCategory, SignalSeverity] = {
    # INFO, not LOW: the subject node of an unassessed investigation carries
    # no severity judgment at all. LOW would paint it as low-risk in the
    # graph, which is the very claim the evidence does not support.
    RiskCategory.UNASSESSED: SignalSeverity.INFO,
    RiskCategory.LOW: SignalSeverity.LOW,
    RiskCategory.GUARDED: SignalSeverity.LOW,  # SignalSeverity has no "guarded" tier
    RiskCategory.SUSPICIOUS: SignalSeverity.SUSPICIOUS,
    RiskCategory.HIGH_RISK: SignalSeverity.HIGH_RISK,
    RiskCategory.CRITICAL: SignalSeverity.CRITICAL,
}

_SIGNAL_TO_RISK: dict[SignalSeverity, RiskCategory] = {
    SignalSeverity.INFO: RiskCategory.LOW,
    SignalSeverity.LOW: RiskCategory.LOW,
    SignalSeverity.SUSPICIOUS: RiskCategory.SUSPICIOUS,
    SignalSeverity.HIGH_RISK: RiskCategory.HIGH_RISK,
    SignalSeverity.CRITICAL: RiskCategory.CRITICAL,
}


def signal_severity_for_risk_category(category: RiskCategory) -> SignalSeverity:
    return _RISK_TO_SIGNAL[category]


def risk_category_for_signal_severity(severity: SignalSeverity) -> RiskCategory:
    return _SIGNAL_TO_RISK[severity]
