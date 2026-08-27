import {
  InfrastructureEdge,
  InfrastructureGraph,
  InfrastructureNode,
  InvestigationComparison,
  InvestigationResult,
} from "@/types/investigation";

/**
 * Client-side mirror of the backend's `domain.investigation.comparison.compare_investigations`
 * — used only by `MockInvestigationService`, which has no server-side
 * comparison endpoint to call. `HttpInvestigationService` never uses this;
 * it calls the real `GET /investigations/{id}/compare/{other_id}` endpoint
 * instead, so the two paths can drift only if this function itself drifts
 * from the backend's algorithm. Same rules apply here as there: compare by
 * canonical id only, never by label; never fuzzy-match; fully deterministic.
 */
export const TARGET_MISMATCH_MESSAGE = "Investigation comparison is only available for the same target.";

export class ComparisonTargetMismatchError extends Error {
  constructor() {
    super(TARGET_MISMATCH_MESSAGE);
    this.name = "ComparisonTargetMismatchError";
  }
}

function diffNodes(
  earlier: InfrastructureGraph,
  later: InfrastructureGraph,
): { added: InfrastructureNode[]; removed: InfrastructureNode[]; unchanged: number } {
  const earlierById = new Map(earlier.nodes.map((n) => [n.id, n]));
  const laterById = new Map(later.nodes.map((n) => [n.id, n]));
  const added = [...laterById.values()].filter((n) => !earlierById.has(n.id));
  const removed = [...earlierById.values()].filter((n) => !laterById.has(n.id));
  let unchanged = 0;
  for (const id of earlierById.keys()) if (laterById.has(id)) unchanged += 1;
  return { added, removed, unchanged };
}

function diffEdges(
  earlier: InfrastructureGraph,
  later: InfrastructureGraph,
): { added: InfrastructureEdge[]; removed: InfrastructureEdge[]; unchanged: number } {
  const earlierById = new Map(earlier.edges.map((e) => [e.id, e]));
  const laterById = new Map(later.edges.map((e) => [e.id, e]));
  const added = [...laterById.values()].filter((e) => !earlierById.has(e.id));
  const removed = [...earlierById.values()].filter((e) => !laterById.has(e.id));
  let unchanged = 0;
  for (const id of earlierById.keys()) if (laterById.has(id)) unchanged += 1;
  return { added, removed, unchanged };
}

/**
 * Compares two completed investigations' infrastructure graphs. Throws
 * `ComparisonTargetMismatchError` if the two investigations aren't of the
 * same domain. `a`/`b` order doesn't matter to the caller: this always
 * reports the chronologically earlier one as `earlier`.
 */
export function compareInvestigationResults(a: InvestigationResult, b: InvestigationResult): InvestigationComparison {
  if (a.domain !== b.domain) throw new ComparisonTargetMismatchError();

  // Ordered by `submittedAt`, with the investigation id as a stable
  // tie-breaker — mirrors the backend's `compare_investigations`. Two
  // investigations of the same target can carry an identical `submittedAt`,
  // and without the secondary key `compare(a, b)` and `compare(b, a)` would
  // disagree on which is `earlier`, flipping the added/removed sets purely
  // with argument order.
  const aTime = new Date(a.submittedAt).getTime();
  const bTime = new Date(b.submittedAt).getTime();
  const aIsEarlier = aTime < bTime || (aTime === bTime && a.id <= b.id);
  const [earlier, later] = aIsEarlier ? [a, b] : [b, a];

  const nodes = diffNodes(earlier.infrastructureGraph, later.infrastructureGraph);
  const edges = diffEdges(earlier.infrastructureGraph, later.infrastructureGraph);

  return {
    targetDomain: earlier.domain,
    earlierInvestigationId: earlier.id,
    earlierSubmittedAt: earlier.submittedAt,
    laterInvestigationId: later.id,
    laterSubmittedAt: later.submittedAt,
    addedNodes: nodes.added,
    removedNodes: nodes.removed,
    unchangedNodeCount: nodes.unchanged,
    addedEdges: edges.added,
    removedEdges: edges.removed,
    unchangedEdgeCount: edges.unchanged,
  };
}
