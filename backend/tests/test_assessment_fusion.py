"""The fusion/assessment layer: score mathematics, modality isolation, and the
honesty of what it reports.

The assessment is a deterministic experimental heuristic, not a learned model,
and the invariants below are what keep it honest:

  * the risk score is exactly `semantic.score * semantic_weight +
    graph.score * graph_weight`, a convex combination — there is no third term
    and no per-finding term
  * findings and reasons are generated *after* fusion and never feed back, so
    nothing derived from a finding may be presented as a score contribution
  * invalid detector output is rejected at the model boundary rather than
    silently fused into a plausible-looking verdict
  * "insufficient evidence" never collapses into "low risk"
"""

from __future__ import annotations

import asyncio

import pytest
from pydantic import ValidationError

from domain.findings.enums import Severity
from domain.investigation.assessment import apply_evidence_floor
from domain.investigation.enums import (
    Classification,
    GraphContextStrength,
    GraphEvaluationState,
    RiskCategory,
    risk_category_from_score,
)
from domain.models.detection import GraphContext, GraphSignal, SemanticSignal
from services.detection.fusion import WeightedFusion
from services.investigation.orchestrator import _FINDING_SEVERITY_WEIGHT


def _context(strength: GraphContextStrength) -> GraphContext:
    return GraphContext(
        node_count=1,
        edge_count=0,
        target_degree=0,
        neighbour_count=0,
        neighbourhood_density=0.0,
        known_related_domains=0,
        strength=strength,
        graph_context_strength=0.0,
    )


def _fuse(semantic: float, graph: float, strength: GraphContextStrength):  # type: ignore[no-untyped-def]
    return asyncio.run(
        WeightedFusion().predict(
            SemanticSignal(score=semantic),
            GraphSignal(score=graph, context_strength=strength),
            _context(strength),
        )
    )


class TestFusionMathematics:
    @pytest.mark.parametrize(
        "strength,expected_graph_weight",
        [
            (GraphContextStrength.LIMITED, 0.175),
            (GraphContextStrength.MODERATE, 0.35),
            (GraphContextStrength.RICH, 0.5),
        ],
    )
    def test_weights_are_normalized_and_context_scaled(
        self, strength: GraphContextStrength, expected_graph_weight: float
    ) -> None:
        result = _fuse(0.0, 0.0, strength)
        assert result.graph_weight == pytest.approx(expected_graph_weight)
        assert result.semantic_weight + result.graph_weight == pytest.approx(1.0)

    def test_the_score_is_exactly_the_weighted_sum_and_nothing_else(self) -> None:
        """No hidden term. If this drifts, some contribution was added that
        the weights do not explain."""
        for strength in GraphContextStrength:
            for semantic in (0.0, 17.5, 63.25, 100.0):
                for graph in (0.0, 42.0, 100.0):
                    result = _fuse(semantic, graph, strength)
                    expected = semantic * result.semantic_weight + graph * result.graph_weight
                    # Full precision, not rounded — see
                    # `TestRiskScoreIsFullPrecisionUntilPresentation` below for
                    # why an intermediate round() here would be wrong.
                    assert result.risk_score == pytest.approx(expected)

    def test_the_score_stays_within_bounds_at_every_corner(self) -> None:
        for strength in GraphContextStrength:
            for semantic in (0.0, 50.0, 100.0):
                for graph in (0.0, 50.0, 100.0):
                    assert 0.0 <= _fuse(semantic, graph, strength).risk_score <= 100.0

    def test_both_modalities_at_zero_produce_zero(self) -> None:
        for strength in GraphContextStrength:
            assert _fuse(0.0, 0.0, strength).risk_score == 0.0

    def test_a_single_modality_can_still_reach_a_high_score(self) -> None:
        """A maximal semantic signal with no graph signal must not be diluted
        into nothing — the context multiplier keeps most of the weight on the
        modality that actually has evidence."""
        assert _fuse(100.0, 0.0, GraphContextStrength.LIMITED).risk_score == pytest.approx(82.5)

    def test_fusion_reports_no_confidence(self) -> None:
        """Neither input carries one; averaging two absent numbers cannot
        produce a present one."""
        assert _fuse(80.0, 80.0, GraphContextStrength.RICH).confidence is None


class TestInvalidDetectorOutputIsRejected:
    """Fusion must never be handed a number it cannot fuse honestly. The
    boundary is the model, so a bad detector fails loudly and typed rather
    than producing a plausible-looking verdict."""

    @pytest.mark.parametrize(
        "score", [float("nan"), float("inf"), float("-inf"), -10.0, 100.001, 1e309]
    )
    def test_out_of_range_semantic_scores_are_refused(self, score: float) -> None:
        with pytest.raises(ValidationError):
            SemanticSignal(score=score)

    @pytest.mark.parametrize("score", [float("nan"), float("inf"), -0.001, 150.0])
    def test_out_of_range_graph_scores_are_refused(self, score: float) -> None:
        with pytest.raises(ValidationError):
            GraphSignal(score=score, context_strength=GraphContextStrength.LIMITED)


class TestReasonWeightIsNotAScoreContribution:
    """`StructuredReason.weight` is a fixed ordering value per severity tier.

    It cannot be a share of the risk score: findings are generated after
    fusion has produced the score and never feed back. Presented as a
    contribution it produced a claim the pipeline cannot support — an
    investigation scoring 0.0 whose only finding was "No Corroborating
    Findings" rendered a filled "15% of the overall risk score" meter.
    """

    def test_weight_is_a_constant_per_severity_not_a_measured_quantity(self) -> None:
        assert _FINDING_SEVERITY_WEIGHT == {
            Severity.CRITICAL: 0.4,
            Severity.HIGH: 0.25,
            Severity.MEDIUM: 0.2,
            Severity.LOW: 0.15,
        }
        # Identical for every finding of a tier: it ranks, it does not measure.
        assert len(set(_FINDING_SEVERITY_WEIGHT.values())) == len(_FINDING_SEVERITY_WEIGHT)

    def test_reason_weights_do_not_sum_to_the_risk_score_in_any_units(self) -> None:
        """A guard against the weights quietly becoming a breakdown later: the
        risk score is a weighted average of two modality scores, so no set of
        per-severity constants can add up to it."""
        result = _fuse(0.0, 0.0, GraphContextStrength.LIMITED)
        assert result.risk_score == 0.0
        # A clean investigation still yields one LOW baseline finding, whose
        # ordering weight is non-zero. The two are unrelated quantities.
        assert _FINDING_SEVERITY_WEIGHT[Severity.LOW] > 0.0


class TestSeverityThresholds:
    @pytest.mark.parametrize(
        "score,expected",
        [
            (0.0, RiskCategory.LOW),
            (19.999, RiskCategory.LOW),
            (20.0, RiskCategory.GUARDED),
            (39.999, RiskCategory.GUARDED),
            (40.0, RiskCategory.SUSPICIOUS),
            (59.999, RiskCategory.SUSPICIOUS),
            (60.0, RiskCategory.HIGH_RISK),
            (79.999, RiskCategory.HIGH_RISK),
            (80.0, RiskCategory.CRITICAL),
            (100.0, RiskCategory.CRITICAL),
        ],
    )
    def test_risk_category_boundaries_are_inclusive_and_total(
        self, score: float, expected: RiskCategory
    ) -> None:
        assert risk_category_from_score(score) == expected

    @pytest.mark.parametrize(
        "score,expected",
        [
            (0.0, Classification.LEGITIMATE),
            (34.999, Classification.LEGITIMATE),
            (35.0, Classification.SUSPICIOUS),
            (64.999, Classification.SUSPICIOUS),
            (65.0, Classification.PHISHING),
            (100.0, Classification.PHISHING),
        ],
    )
    def test_classification_boundaries_are_inclusive_and_total(
        self, score: float, expected: Classification
    ) -> None:
        assert _fuse(score, score, GraphContextStrength.RICH).classification == expected

    def test_the_two_threshold_systems_are_pinned_where_they_disagree(self) -> None:
        """`Classification` (3 buckets, 35/65) and `RiskCategory` (5 buckets,
        20/40/60/80) bucket the same score on different boundaries, so they
        report different words in [35,40) and [60,65). That is a consequence
        of two vocabularies at different granularity, and it is pinned here so
        any future change to either set is a deliberate one rather than a
        silent drift."""
        assert _fuse(37.0, 37.0, GraphContextStrength.RICH).classification is Classification.SUSPICIOUS
        assert risk_category_from_score(37.0) is RiskCategory.GUARDED

        assert _fuse(62.0, 62.0, GraphContextStrength.RICH).classification is Classification.SUSPICIOUS
        assert risk_category_from_score(62.0) is RiskCategory.HIGH_RISK


class TestRiskScoreIsFullPrecisionUntilPresentation:
    """§11: rounding must never happen before a threshold decision reads the
    score. `WeightedFusion.predict` used to return `round(risk_score, 2)`,
    and the orchestrator fed that already-rounded number straight into
    `risk_category_from_score` — a second, coarser threshold system (20/40/
    60/80, not this module's 35/65). A raw score that was genuinely on the
    low side of one of *those* boundaries could round across it before the
    category check ever saw the real value.

    Unreachable through the two heuristic detectors wired up today — every
    score `LexicalSemanticDetector`/`StructuralGraphDetector` can produce is
    an integer, and the only three graph weights (0.175, 0.35, 0.5) keep the
    fused result on a coarser grid than the rounding error could cross. It
    is fully reachable through `WeightedFusion` itself, which is exactly what
    a trained replacement detector would feed it — real-valued scores, not
    hand-picked integers — so the fusion boundary has to be correct for
    inputs the current detectors happen never to produce.
    """

    def test_fusion_result_carries_the_exact_convex_combination(self) -> None:
        result = _fuse(63.25, 42.0, GraphContextStrength.MODERATE)
        expected = 63.25 * result.semantic_weight + 42.0 * result.graph_weight
        assert result.risk_score == expected  # bit-exact: no intermediate round()

    def test_a_raw_score_just_under_a_risk_category_boundary_is_not_promoted(self) -> None:
        """semantic=27.5, graph=98.9 under LIMITED context (w_g=0.175) fuses
        to 39.995 — genuinely below 40, so `RiskCategory.GUARDED`. Rounding
        that to 40.0 before the category check would have promoted it to
        `RiskCategory.SUSPICIOUS` purely as a display artifact."""
        result = _fuse(27.5, 98.9, GraphContextStrength.LIMITED)
        assert result.risk_score == pytest.approx(39.995)
        assert risk_category_from_score(result.risk_score) is RiskCategory.GUARDED
        # The naive, buggy composition — round for display, then bucket the
        # rounded value — would have disagreed. Pinning both sides makes the
        # regression visible if either one changes.
        assert risk_category_from_score(round(result.risk_score, 2)) is RiskCategory.SUSPICIOUS

    def test_the_orchestrators_own_composition_uses_the_unrounded_score(self) -> None:
        """Mirrors `InvestigationService.investigate`'s exact call shape
        (`risk_category_from_score(fusion.risk_score)`, evaluated before the
        presentation-rounded `risk_score` is ever assembled into a result) at
        the boundary case above, plus its symmetric counterpart just over the
        line."""
        just_under = _fuse(27.5, 98.9, GraphContextStrength.LIMITED)
        assert risk_category_from_score(just_under.risk_score) is RiskCategory.GUARDED

        just_over = _fuse(27.5, 99.1, GraphContextStrength.LIMITED)
        assert just_over.risk_score == pytest.approx(40.03)
        assert risk_category_from_score(just_over.risk_score) is RiskCategory.SUSPICIOUS


class TestInsufficientEvidenceNeverBecomesSafe:
    def test_zero_coverage_downgrades_a_clean_verdict_to_unassessed(self) -> None:
        classification, category = apply_evidence_floor(
            Classification.LEGITIMATE, RiskCategory.LOW, evidence_coverage=0.0
        )
        # UNASSESSED, specifically — not LOW. "Nothing was observed" and "we
        # looked and found little risk" are different claims, and only one of
        # them is supported when no provider returned anything.
        assert classification is Classification.INSUFFICIENT_EVIDENCE
        assert category is RiskCategory.UNASSESSED

    def test_an_adverse_verdict_passes_through_untouched(self) -> None:
        """The asymmetry is deliberate: absence of evidence blocks only the
        reassuring verdict. A provider outage must never be able to make a
        target look worse."""
        for verdict in (Classification.SUSPICIOUS, Classification.PHISHING):
            classification, category = apply_evidence_floor(
                verdict, RiskCategory.HIGH_RISK, evidence_coverage=0.0
            )
            assert classification is verdict
            assert category is RiskCategory.HIGH_RISK

    def test_any_evidence_at_all_leaves_the_verdict_alone(self) -> None:
        classification, category = apply_evidence_floor(
            Classification.LEGITIMATE, RiskCategory.LOW, evidence_coverage=20.0
        )
        assert classification is Classification.LEGITIMATE
        assert category is RiskCategory.LOW


class TestModalityIsolation:
    """§3: the two modalities must stay independently measurable, which is the
    whole point of keeping a heuristic baseline before the learned model. The
    semantic side is asserted in `test_semantic_detector.py`; this is the
    graph side and the fusion boundary.
    """

    def test_the_graph_detector_cannot_see_the_semantic_signal(self) -> None:
        import inspect

        from services.detection.graph import GraphDetector, StructuralGraphDetector

        for cls in (GraphDetector, StructuralGraphDetector):
            parameters = list(inspect.signature(cls.predict).parameters)
            assert parameters == ["self", "hostname", "graph", "context"], cls.__name__

        # Identifiers, not raw text: the module legitimately *mentions* the
        # semantic detector in prose ("no confidence, for the same reason as
        # the semantic detector"), which is a comment, not a dependency.
        import ast
        import textwrap

        tree = ast.parse(textwrap.dedent(inspect.getsource(StructuralGraphDetector)))
        identifiers = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        identifiers |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        for forbidden in ("SemanticSignal", "semantic", "matched_brand", "credential_keyword", "assess_hostname"):
            assert forbidden not in identifiers, f"graph detector references {forbidden}"

    def test_the_graph_detector_imports_no_semantic_module(self) -> None:
        import ast
        from pathlib import Path

        tree = ast.parse(Path("src/services/detection/graph.py").read_text())
        imported: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported += [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                imported.append(node.module or "")

        for module in imported:
            assert "heuristics" not in module
            assert not module.startswith("services.detection.semantic")

    def test_fusion_reads_only_the_two_signals_and_the_context(self) -> None:
        import inspect

        from services.detection.fusion import FusionDetector, WeightedFusion

        for cls in (FusionDetector, WeightedFusion):
            parameters = list(inspect.signature(cls.predict).parameters)
            assert parameters == ["self", "semantic", "graph", "context"], cls.__name__

    def test_only_the_scores_and_context_strength_move_the_fused_result(self) -> None:
        """Feature lists differ wildly between the two calls; the result must
        not, because fusion reads `.score` and `context.strength` only."""
        bare = asyncio.run(
            WeightedFusion().predict(
                SemanticSignal(score=40.0),
                GraphSignal(score=20.0, context_strength=GraphContextStrength.MODERATE),
                _context(GraphContextStrength.MODERATE),
            )
        )
        from domain.models.detection import SignalFeature

        decorated = asyncio.run(
            WeightedFusion().predict(
                SemanticSignal(score=40.0, features=[SignalFeature(name="brand_lookalike", value="paypal")]),
                GraphSignal(
                    score=20.0,
                    context_strength=GraphContextStrength.MODERATE,
                    features=[SignalFeature(name="suspicious_neighbours", value="9")],
                ),
                _context(GraphContextStrength.MODERATE),
            )
        )
        assert bare == decorated


class TestDeterminism:
    def test_repeated_fusion_of_identical_input_is_byte_identical(self) -> None:
        results = {
            _fuse(63.5, 22.25, GraphContextStrength.MODERATE).model_dump_json() for _ in range(100)
        }
        assert len(results) == 1

    def test_an_intervening_fusion_does_not_change_a_later_one(self) -> None:
        first = _fuse(10.0, 10.0, GraphContextStrength.LIMITED)
        _fuse(100.0, 100.0, GraphContextStrength.RICH)
        assert _fuse(10.0, 10.0, GraphContextStrength.LIMITED) == first


class TestGraphEvaluationStateIsDistinctFromScoreZero:
    """§17: `graph score 0` and `graph unavailable` must not be one state.

    A score of 0.0 is the honest result for a domain whose providers all
    answered and whose graph held nothing suspicious. It is also what a domain
    gets when every provider failed and the graph holds only the submitted
    target. The first is an assessment; the second is the absence of one.
    """

    @staticmethod
    def _graph_signal(state: GraphEvaluationState, score: float, strength: GraphContextStrength) -> GraphSignal:
        return GraphSignal(score=score, context_strength=strength, evaluation_state=state)

    def test_evaluated_with_score_zero_still_carries_graph_weight(self) -> None:
        """It found nothing, and that is a real finding that lowers the score."""
        result = asyncio.run(
            WeightedFusion().predict(
                SemanticSignal(score=80.0),
                self._graph_signal(GraphEvaluationState.EVALUATED, 0.0, GraphContextStrength.RICH),
                _context(GraphContextStrength.RICH),
            )
        )
        assert result.graph_weight == 0.5
        assert result.risk_score == 40.0

    def test_no_observed_infrastructure_carries_no_weight_at_all(self) -> None:
        """Nothing was assessed, so the absent modality contributes nothing —
        the score becomes exactly what the available evidence says."""
        result = asyncio.run(
            WeightedFusion().predict(
                SemanticSignal(score=80.0),
                self._graph_signal(
                    GraphEvaluationState.NO_OBSERVED_INFRASTRUCTURE, 0.0, GraphContextStrength.LIMITED
                ),
                _context(GraphContextStrength.LIMITED),
            )
        )
        assert result.graph_weight == 0.0
        assert result.semantic_weight == 1.0
        assert result.risk_score == 80.0

    def test_the_two_states_produce_different_scores_from_identical_numbers(self) -> None:
        """The whole point: same score, same context bucket, different meaning."""
        evaluated = asyncio.run(
            WeightedFusion().predict(
                SemanticSignal(score=80.0),
                self._graph_signal(GraphEvaluationState.EVALUATED, 0.0, GraphContextStrength.LIMITED),
                _context(GraphContextStrength.LIMITED),
            )
        )
        unavailable = asyncio.run(
            WeightedFusion().predict(
                SemanticSignal(score=80.0),
                self._graph_signal(
                    GraphEvaluationState.NO_OBSERVED_INFRASTRUCTURE, 0.0, GraphContextStrength.LIMITED
                ),
                _context(GraphContextStrength.LIMITED),
            )
        )
        assert evaluated.risk_score == 66.0
        assert unavailable.risk_score == 80.0
        assert evaluated.risk_score != unavailable.risk_score

    def test_an_unavailable_graph_never_raises_risk_above_the_available_evidence(self) -> None:
        """§4: unavailable is neither suspicious nor reassuring. The result is
        the semantic score exactly — nothing is added for the missing side."""
        for semantic in (0.0, 25.0, 50.0, 100.0):
            result = asyncio.run(
                WeightedFusion().predict(
                    SemanticSignal(score=semantic),
                    self._graph_signal(
                        GraphEvaluationState.NO_OBSERVED_INFRASTRUCTURE, 0.0, GraphContextStrength.LIMITED
                    ),
                    _context(GraphContextStrength.LIMITED),
                )
            )
            assert result.risk_score == semantic

    @pytest.mark.parametrize(
        "score,strength",
        [
            (40.0, GraphContextStrength.LIMITED),  # nothing assessed, yet a finding
            (0.1, GraphContextStrength.LIMITED),
            (0.0, GraphContextStrength.RICH),  # nothing assessed, yet rich context
            (0.0, GraphContextStrength.MODERATE),
        ],
    )
    def test_inconsistent_availability_states_are_rejected(
        self, score: float, strength: GraphContextStrength
    ) -> None:
        """§19: reject contradictory combinations rather than silently
        normalizing them into a plausible-looking verdict."""
        with pytest.raises(ValidationError):
            GraphSignal(
                score=score,
                context_strength=strength,
                evaluation_state=GraphEvaluationState.NO_OBSERVED_INFRASTRUCTURE,
            )

    def test_the_state_defaults_to_evaluated_for_records_predating_the_field(self) -> None:
        assert (
            GraphSignal(score=0.0, context_strength=GraphContextStrength.RICH).evaluation_state
            is GraphEvaluationState.EVALUATED
        )
