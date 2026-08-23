import {
  Evidence,
  Finding,
  GraphContextStrength,
  InvestigationDiagnostics,
  InvestigationResult,
  ProviderDiagnostic,
  ProviderRunStatus,
} from "@/types/investigation";
import { sourceLabel } from "@/lib/evidence-source";

/**
 * View-model builders for the Evidence & Assessment Center — every function
 * here is a pure derivation over an already-fetched `InvestigationResult`,
 * never a new API call and never an invented number. Centralized so
 * "evidence count", "finding support matrix", etc. are computed exactly
 * once per shape rather than re-derived ad hoc in each component; callers
 * wrap these in `useMemo` keyed on the investigation (see
 * `assessment-tab.tsx`) so a re-render never re-walks the whole finding
 * list — see §29 of the milestone spec.
 */

/** One evidence item plus which finding it belongs to — the flattened shape most of this module works over. */
export interface EvidenceWithFinding {
  evidence: Evidence;
  findingId: string;
  findingTitle: string;
}

export function allEvidence(investigation: InvestigationResult): EvidenceWithFinding[] {
  return investigation.findings.flatMap((finding) =>
    finding.evidence.map((evidence) => ({ evidence, findingId: finding.id, findingTitle: finding.title })),
  );
}

export interface EvidenceCounts {
  total: number;
  bySource: { source: string; label: string; count: number }[];
}

export function evidenceCounts(investigation: InvestigationResult): EvidenceCounts {
  const items = allEvidence(investigation);
  const bySourceMap = new Map<string, number>();
  for (const { evidence } of items) {
    const key = evidence.source ?? "unknown";
    bySourceMap.set(key, (bySourceMap.get(key) ?? 0) + 1);
  }
  const bySource = [...bySourceMap.entries()]
    .map(([source, count]) => ({ source, label: sourceLabel(source), count }))
    .sort((a, b) => b.count - a.count);

  return { total: items.length, bySource };
}

/** §13: Finding -> which evidence (type + source) actually supports it — generated only from real finding/evidence data, never an inferred relationship. */
export interface FindingSupportRow {
  finding: Finding;
  supportedBy: { type: string; label: string; source: string | undefined }[];
}

export function findingSupportMatrix(investigation: InvestigationResult): FindingSupportRow[] {
  return investigation.findings.map((finding) => ({
    finding,
    supportedBy: finding.evidence.map((e) => ({ type: e.type, label: e.label, source: e.source })),
  }));
}

export type ProviderState = "available" | "empty" | "unavailable" | "simulated";

export interface ProviderAvailability {
  provider: string;
  label: string;
  state: ProviderState;
  /** A short, honest phrase for what happened — "12 certificates", "No certificates found", "Request timed out". Never a guess. */
  detail?: string;
  durationMs?: number;
  errorCode?: string;
}

const PROVIDER_STATE_BY_RUN_STATUS: Record<ProviderRunStatus, ProviderState> = {
  ok: "available",
  empty: "empty",
  failed: "unavailable",
  simulated: "simulated",
};

/** Turns an error code into something readable without inventing a cause it doesn't state. */
function failureDetail(errorCode: string | undefined): string {
  if (!errorCode) return "Request failed";
  if (errorCode.endsWith("_timeout")) return "Request timed out";
  if (errorCode.endsWith("_unavailable")) return "Service unavailable";
  if (errorCode.endsWith("_invalid_response")) return "Unreadable response";
  if (errorCode.endsWith("_not_found")) return "No record found";
  if (errorCode === "tls_no_public_address") return "Refused: non-public address";
  // Permanent rather than transient: roughly a third of TLDs publish no RDAP
  // service at all, so "unavailable" would suggest a retry could help.
  if (errorCode === "rdap_tld_not_supported") return "No RDAP service for this TLD";
  if (errorCode === "ct_rate_limited") return "Rate limited";
  return "Request failed";
}

function providerDetail(p: ProviderDiagnostic): string | undefined {
  switch (p.status) {
    case "failed":
      return failureDetail(p.errorCode);
    case "empty":
      return "No records returned";
    case "simulated":
      return "Simulated — no provider contacted";
    case "ok":
      return p.recordCount !== undefined ? `${p.recordCount} record${p.recordCount === 1 ? "" : "s"}` : undefined;
  }
}

/**
 * Real per-provider outcomes only, one row per call the backend actually
 * made. Four states rather than two: "ran and found nothing" is a real
 * answer about the domain and must not read as an outage, and a simulated
 * run must not read as either.
 */
export function providerAvailability(diagnostics: InvestigationDiagnostics): ProviderAvailability[] {
  return diagnostics.providers.map((p: ProviderDiagnostic) => ({
    provider: p.provider,
    label: sourceLabel(p.provider),
    state: PROVIDER_STATE_BY_RUN_STATUS[p.status],
    detail: providerDetail(p),
    durationMs: p.durationMs,
    errorCode: p.errorCode,
  }));
}

const GRAPH_CONTEXT_LABEL: Record<GraphContextStrength, string> = {
  [GraphContextStrength.Limited]: "Limited",
  [GraphContextStrength.Moderate]: "Medium",
  [GraphContextStrength.Rich]: "Dense",
};

export function graphContextLabel(strength: GraphContextStrength): string {
  return GRAPH_CONTEXT_LABEL[strength];
}

/**
 * A reference from an evidence item to a graph node/edge, resolved against
 * the CURRENT graph — never assumed to exist. §27: a stale or
 * cross-investigation reference must degrade to a controlled "not found"
 * state, not a crash or a silently-broken link.
 */
export type GraphReference =
  | { kind: "node"; id: string; found: true }
  | { kind: "edge"; id: string; found: true }
  | { kind: "node" | "edge"; id: string; found: false };

export function resolveGraphReference(
  evidence: Pick<Evidence, "entityId" | "relationshipId">,
  graph: InvestigationResult["infrastructureGraph"],
): GraphReference | undefined {
  if (evidence.entityId) {
    const found = graph.nodes.some((n) => n.id === evidence.entityId);
    return { kind: "node", id: evidence.entityId, found } as GraphReference;
  }
  if (evidence.relationshipId) {
    const found = graph.edges.some((e) => e.id === evidence.relationshipId);
    return { kind: "edge", id: evidence.relationshipId, found } as GraphReference;
  }
  return undefined;
}

/**
 * §5 (Evidence Navigation): findings that cite a given graph node as
 * supporting evidence — the exact inverse of `resolveGraphReference`'s
 * evidence-\>node direction, so `NodeDetailPanel` can offer "related
 * findings" using the same `entityId` cross-reference already in the wire
 * contract, never an inferred relationship. A finding qualifies if *any* of
 * its evidence items' `entityId` matches this node's id.
 */
export function findingsForNode(findings: Finding[], nodeId: string): Finding[] {
  return findings.filter((finding) => finding.evidence.some((e) => e.entityId === nodeId));
}

/**
 * §5: evidence items that cite a given graph relationship — the inverse of
 * `resolveGraphReference`'s edge direction, so `EdgeDetailPanel` can offer
 * "related evidence" from the same `relationshipId` cross-reference, never
 * an inferred one.
 */
export function evidenceForRelationship(findings: Finding[], edgeId: string): Evidence[] {
  return findings.flatMap((finding) => finding.evidence.filter((e) => e.relationshipId === edgeId));
}
