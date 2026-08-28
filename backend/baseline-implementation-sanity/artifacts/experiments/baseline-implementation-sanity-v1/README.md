# SYNTHETIC / PIPELINE VALIDATION ONLY

Every number in this experiment comes from a synthetic fixture, not real phishing/legitimate data. Nothing here is a real-world result, and neither modality should be read as superior based on it.

# Comparison experiment: baseline-implementation-sanity-v1

Dataset: SYNTHETIC 30-sample fixture (tests/ml/experiments/fixtures.py) — implementation sanity only

## Coverage (test split)
- total=9 graph_available=8 semantic_available=9 joint=8

## Primary comparison (joint subset)
- Graph-only  F1=0.666667 precision=0.5 recall=1.0
- Semantic-only F1=0.857143 precision=1.0 recall=0.75
- F1 difference (graph - semantic): -0.190476

## Disagreement
- agreement_rate=0.375 disagreement_rate=0.625 both_correct=3 both_wrong=0 graph_correct_semantic_wrong=1 semantic_correct_graph_wrong=4

See config.json, metrics.json, coverage.json, disagreement.json, and error_analysis.json for full detail.
