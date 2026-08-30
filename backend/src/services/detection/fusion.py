"""The fusion boundary: combines the semantic and graph signals into one verdict.

`WeightedFusion` is a documented arithmetic combination, not a trained fusion
model. `graph_weight` is scaled down when `GraphContext.strength` is `LIMITED`,
so a domain whose infrastructure we barely observed does not get a confidently
graph-driven verdict.

It reports no confidence. Its inputs have none — both detectors are rule sets —
and averaging two absent numbers cannot produce a present one.

THE TWO CASES
=============
The score is always a convex combination, `semantic * w_s + graph * w_g` with
`w_s + w_g == 1`. Which weights apply depends on whether the graph modality
had anything to assess — `GraphSignal.evaluation_state`, not the graph score:

  evaluated                    w_g = clamp(0.5 * ctx_multiplier, 0.15, 0.85)
                               w_s = 1 - w_g
                               ctx_multiplier: limited 0.35, moderate 0.7,
                               rich 1.0

  no_observed_infrastructure   w_g = 0.0, w_s = 1.0

The second case is renormalization onto the available modality, not a special
score. A graph that was evaluated and found nothing still carries `w_g` and a
score of 0.0 — that is a real finding and it legitimately lowers the result. A
graph that could not be evaluated carries no weight at all, so it moves the
result neither down nor up.

PRECISION
=========
`FusionResult.risk_score` is the exact convex combination above — never
rounded here. `classification` (35/65) is decided against that exact number,
and the caller decides `risk_category` (20/40/60/80, a different threshold
set — see `domain/investigation/enums.py`) against the same exact number.
Rounding before either decision is what let a fused score of 39.995 —
genuinely below 40 — read as 40.0 and get bucketed as `SUSPICIOUS` instead of
`GUARDED`. Presentation rounding belongs strictly after every threshold in
the pipeline has run; see `InvestigationService.investigate`.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from domain.investigation.enums import (
    Classification,
    GraphContextStrength,
    GraphEvaluationState,
)
from domain.models.detection import FusionResult, GraphContext, GraphSignal, SemanticSignal

_BASE_GRAPH_WEIGHT = 0.5
_MIN_GRAPH_WEIGHT = 0.15
_MAX_GRAPH_WEIGHT = 0.85

# How much of the base graph weight survives at each context strength — the
# weaker the observed infrastructure context, the less the graph signal is
# trusted relative to the semantic one.
_CONTEXT_MULTIPLIER: dict[GraphContextStrength, float] = {
    GraphContextStrength.LIMITED: 0.35,
    GraphContextStrength.MODERATE: 0.7,
    GraphContextStrength.RICH: 1.0,
}

_PHISHING_THRESHOLD = 65.0
_SUSPICIOUS_THRESHOLD = 35.0


class FusionDetector(ABC):
    @abstractmethod
    async def predict(
        self, semantic: SemanticSignal, graph: GraphSignal, context: GraphContext
    ) -> FusionResult:
        """Combine `semantic` and `graph` into a single risk score and classification."""
        raise NotImplementedError


class WeightedFusion(FusionDetector):
    async def predict(
        self, semantic: SemanticSignal, graph: GraphSignal, context: GraphContext
    ) -> FusionResult:
        if graph.evaluation_state is GraphEvaluationState.NO_OBSERVED_INFRASTRUCTURE:
            # Nothing was assessed, so there is no graph finding to weigh.
            # Renormalizing onto the one modality that does have evidence —
            # `w_g = 0, w_s = 1` — is the only combination that lets the
            # absent modality contribute nothing at all.
            #
            # The alternative, and what this did before, is to keep the
            # context-scaled weights and multiply the graph term by a score of
            # 0.0. That is not neutral: it drags the result toward zero in
            # proportion to `w_g`, so a hostname the semantic rules scored 80
            # came out at 66 purely because its providers had failed. Absence
            # of graph evidence was being reported as partial reassurance.
            #
            # This is not the reverse error either. The score becomes exactly
            # what the available evidence says and no more; nothing is added
            # for the missing modality, so an unavailable graph can neither
            # raise nor lower the result. Whether an investigation collected
            # enough to be assessed at all is a separate question, answered by
            # the evidence floor in `domain/investigation/assessment.py`.
            graph_weight = 0.0
            semantic_weight = 1.0
        else:
            graph_weight = _BASE_GRAPH_WEIGHT * _CONTEXT_MULTIPLIER[context.strength]
            graph_weight = max(_MIN_GRAPH_WEIGHT, min(_MAX_GRAPH_WEIGHT, graph_weight))
            semantic_weight = 1.0 - graph_weight

        risk_score = (semantic.score * semantic_weight) + (graph.score * graph_weight)

        if risk_score >= _PHISHING_THRESHOLD:
            classification = Classification.PHISHING
        elif risk_score >= _SUSPICIOUS_THRESHOLD:
            classification = Classification.SUSPICIOUS
        else:
            classification = Classification.LEGITIMATE

        return FusionResult(
            classification=classification,
            # Full precision, not rounded here. `risk_category_from_score`
            # (see `domain/investigation/enums.py`) buckets this same number
            # again downstream, on different boundaries (20/40/60/80 instead
            # of this method's 35/65) — rounding it first can move a score
            # across one of *those* boundaries that the true value never
            # reached: semantic=27.5, graph=98.9 under LIMITED context fuses
            # to 39.995 (genuinely GUARDED, < 40), and rounding it to 40.0
            # before the category check promoted it to SUSPICIOUS. Every
            # threshold decision in this pipeline must see the same
            # full-precision number; presentation rounding happens exactly
            # once, after the last of them runs — see
            # `InvestigationService.investigate` in
            # `services/investigation/orchestrator.py`.
            risk_score=risk_score,
            # Neither input carries a confidence, so neither does the result.
            confidence=None,
            semantic_weight=round(semantic_weight, 4),
            graph_weight=round(graph_weight, 4),
        )
