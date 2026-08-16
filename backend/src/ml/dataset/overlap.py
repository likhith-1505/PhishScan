"""Cross-split infrastructure overlap diagnostics.

A purely temporal split can still put the *same* IP, ASN, certificate,
nameserver, or even the same target domain (observed at two different
times) on both sides of a train/test boundary — that's not automatically
invalid (a production system legitimately re-encounters previously-seen
infrastructure), but it is exactly the kind of thing a temporal-split
result needs to be reported alongside, not silently ignored. This module
only measures overlap; nothing here removes or rebalances a split — see
`splits.py`.
"""

from __future__ import annotations

from dataclasses import dataclass

from domain.infrastructure.enums import NodeType
from ml.dataset.types import GraphSample


@dataclass(frozen=True)
class OverlapCounts:
    left_count: int
    right_count: int
    shared_count: int
    jaccard: float
    """`shared_count / |left ∪ right|`, `0.0` when both sides are empty."""


@dataclass(frozen=True)
class SplitPairOverlap:
    target_domain: OverlapCounts
    ip: OverlapCounts
    asn: OverlapCounts
    certificate: OverlapCounts
    nameserver: OverlapCounts


@dataclass(frozen=True)
class OverlapReport:
    train_vs_validation: SplitPairOverlap
    train_vs_test: SplitPairOverlap
    validation_vs_test: SplitPairOverlap


def _node_ids_of_type(samples: list[GraphSample], node_type: NodeType) -> set[str]:
    return {node.id for sample in samples for node in sample.graph.nodes if node.type is node_type}


def _target_domains(samples: list[GraphSample]) -> set[str]:
    return {sample.target_domain for sample in samples}


def _counts(left: set[str], right: set[str]) -> OverlapCounts:
    shared = left & right
    union = left | right
    jaccard = round(len(shared) / len(union), 4) if union else 0.0
    return OverlapCounts(left_count=len(left), right_count=len(right), shared_count=len(shared), jaccard=jaccard)


def _pair_overlap(left: list[GraphSample], right: list[GraphSample]) -> SplitPairOverlap:
    return SplitPairOverlap(
        target_domain=_counts(_target_domains(left), _target_domains(right)),
        ip=_counts(_node_ids_of_type(left, NodeType.IP), _node_ids_of_type(right, NodeType.IP)),
        asn=_counts(_node_ids_of_type(left, NodeType.ASN), _node_ids_of_type(right, NodeType.ASN)),
        certificate=_counts(
            _node_ids_of_type(left, NodeType.TLS_CERTIFICATE), _node_ids_of_type(right, NodeType.TLS_CERTIFICATE)
        ),
        nameserver=_counts(_node_ids_of_type(left, NodeType.NAMESERVER), _node_ids_of_type(right, NodeType.NAMESERVER)),
    )


def compute_overlap_diagnostics(
    train: list[GraphSample], validation: list[GraphSample], test: list[GraphSample]
) -> OverlapReport:
    return OverlapReport(
        train_vs_validation=_pair_overlap(train, validation),
        train_vs_test=_pair_overlap(train, test),
        validation_vs_test=_pair_overlap(validation, test),
    )
