import type { InfrastructureEdge, InfrastructureGraph } from "@/types/investigation";

/**
 * Small, deliberately unambitious graph-relationship helpers for the
 * investigation graph workspace — one-hop neighbourhoods, directional
 * connection counts, and a single BFS shortest-path search over real
 * observed edges. Nothing here implements a general graph-algorithms
 * library; the milestone this shipped under is explicit that only the
 * minimum needed for these specific interactions belongs here.
 */

export type EdgeDirection = "incoming" | "outgoing" | "both";

/** A node's edges split by direction relative to it — never a combined count, so "5 relationships" never hides "5 in, 0 out". */
export interface NodeConnections {
  incoming: InfrastructureEdge[];
  outgoing: InfrastructureEdge[];
}

export function nodeConnections(graph: InfrastructureGraph, nodeId: string): NodeConnections {
  const incoming: InfrastructureEdge[] = [];
  const outgoing: InfrastructureEdge[] = [];
  for (const edge of graph.edges) {
    if (edge.target === nodeId) incoming.push(edge);
    else if (edge.source === nodeId) outgoing.push(edge);
  }
  return { incoming, outgoing };
}

/** The real evidence-source values backing a node's own directly-connected relationships — never fabricated, never assumed. */
export function relationshipSources(graph: InfrastructureGraph, nodeId: string): string[] {
  const { incoming, outgoing } = nodeConnections(graph, nodeId);
  const sources = new Set<string>();
  for (const edge of [...incoming, ...outgoing]) {
    if (edge.evidenceSource) sources.add(edge.evidenceSource);
  }
  return [...sources].sort();
}

/** Every distinct evidence source actually present across a graph's nodes and edges — drives the graph top bar's "Sources" count. */
export function graphSourceCount(graph: InfrastructureGraph): number {
  const sources = new Set<string>();
  for (const node of graph.nodes) if (node.evidenceSource) sources.add(node.evidenceSource);
  for (const edge of graph.edges) if (edge.evidenceSource) sources.add(edge.evidenceSource);
  return sources.size;
}

/**
 * The selected node plus its direct neighbours and the edges between them —
 * "Show 1-hop neighbourhood": never recurses beyond one hop. `direction`
 * restricts which of the node's own edges count as "direct" for this
 * purpose, matching whatever direction filter is currently active.
 */
export function oneHopNeighbourhood(
  graph: InfrastructureGraph,
  nodeId: string,
  direction: EdgeDirection = "both",
): { nodeIds: Set<string>; edgeIds: Set<string> } {
  const { incoming, outgoing } = nodeConnections(graph, nodeId);
  const relevant = direction === "incoming" ? incoming : direction === "outgoing" ? outgoing : [...incoming, ...outgoing];

  const nodeIds = new Set<string>([nodeId]);
  const edgeIds = new Set<string>();
  for (const edge of relevant) {
    edgeIds.add(edge.id);
    nodeIds.add(edge.source);
    nodeIds.add(edge.target);
  }
  return { nodeIds, edgeIds };
}

/**
 * Shortest OBSERVED path between two nodes, using only real existing graph
 * edges — a single breadth-first search over the graph treated as
 * undirected (a relationship connects two entities regardless of which one
 * the edge's `source`/`target` happens to point from). Returns `null` when
 * no path exists (the two nodes aren't connected through any observed
 * relationship) rather than fabricating one.
 */
export function shortestObservedPath(
  graph: InfrastructureGraph,
  fromId: string,
  toId: string,
): { nodeIds: string[]; edgeIds: string[] } | null {
  if (fromId === toId) return { nodeIds: [fromId], edgeIds: [] };

  const adjacency = new Map<string, { neighbourId: string; edgeId: string }[]>();
  for (const edge of graph.edges) {
    if (!adjacency.has(edge.source)) adjacency.set(edge.source, []);
    if (!adjacency.has(edge.target)) adjacency.set(edge.target, []);
    adjacency.get(edge.source)?.push({ neighbourId: edge.target, edgeId: edge.id });
    adjacency.get(edge.target)?.push({ neighbourId: edge.source, edgeId: edge.id });
  }

  const visited = new Set<string>([fromId]);
  const predecessor = new Map<string, { fromNodeId: string; edgeId: string }>();
  const queue: string[] = [fromId];

  while (queue.length > 0) {
    const current = queue.shift() as string;
    if (current === toId) break;
    for (const { neighbourId, edgeId } of adjacency.get(current) ?? []) {
      if (visited.has(neighbourId)) continue;
      visited.add(neighbourId);
      predecessor.set(neighbourId, { fromNodeId: current, edgeId });
      queue.push(neighbourId);
    }
  }

  if (!visited.has(toId)) return null;

  const nodeIds: string[] = [toId];
  const edgeIds: string[] = [];
  let cursor = toId;
  while (cursor !== fromId) {
    const step = predecessor.get(cursor);
    if (!step) return null; // defensive — shouldn't happen given the visited check above
    edgeIds.push(step.edgeId);
    nodeIds.push(step.fromNodeId);
    cursor = step.fromNodeId;
  }

  return { nodeIds: nodeIds.reverse(), edgeIds: edgeIds.reverse() };
}

/**
 * Whether certificate transparency recorded a certificate *other than* the one
 * the target is currently serving.
 *
 * Read from the graph rather than by comparing the two certificates' fields,
 * because the backend has already made this determination and the graph is
 * where it is recorded: a certificate node is identified by its SHA-256 DER
 * digest, so one certificate observed both live and in CT is a single node
 * carrying both a `presents_cert` and an `observed_in_ct` edge, and two
 * genuinely different certificates are two nodes.
 *
 * The comparison this replaces was `ct.serialNumber !== certificate.serialNumber`,
 * which compared unlike values. Cert Spotter's API reports no serial number, so
 * its adapter puts the certificate's SHA-256 fingerprint in that field (a
 * deliberate, documented substitution — the digest is the stronger identity).
 * A fingerprint can never equal an X.509 serial, so the test was
 * unconditionally true whenever Cert Spotter answered — which, with crt.sh
 * returning 502 for months, is every time. wikipedia.org demonstrated it: the
 * live and logged certificates are byte-identical (`08e0b65d…`, confirmed
 * against `openssl s_client`), the graph correctly held one node, and the
 * certificate inspector nonetheless presented it as two separate
 * certificates — the exact conflation that panel exists to prevent, inverted.
 */
export function ctRecordedADifferentCertificate(graph: InfrastructureGraph): boolean {
  let liveCertificateId: string | undefined;
  const ctCertificateIds = new Set<string>();
  for (const edge of graph.edges) {
    if (edge.relation === "presents_cert") liveCertificateId = edge.target;
    else if (edge.relation === "observed_in_ct") ctCertificateIds.add(edge.target);
  }
  if (ctCertificateIds.size === 0) return false;
  // No live certificate to contrast with: the CT record is the only
  // certificate evidence there is, so it is not a *divergence* from anything.
  if (liveCertificateId === undefined) return false;
  return !ctCertificateIds.has(liveCertificateId);
}
