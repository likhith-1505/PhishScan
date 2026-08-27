/**
 * Domain model for PhishScan investigations.
 *
 * This module intentionally has zero knowledge of how results are produced
 * (mock data today, a machine-learning backend later). UI code should only
 * ever depend on the types in this file, never on service/transport details.
 *
 * Everything here is a pure type declaration that erases at build time. The
 * domain's *runtime* values (the enums, and `SEVERITY_ORDER`) live in
 * `investigation-enums.ts` — see that module for why the two are kept
 * apart — and are re-exported below, so `from "@/types/investigation"`
 * keeps working for both.
 */

import {
  Classification,
  EnrichmentProvenance,
  GraphContextStrength,
  GraphEvaluationState,
  InvestigationStatus,
  InvestigationTrackingStatus,
  ModelStatus,
  RiskCategory,
  Severity,
  SignalCategory,
  SignalSeverity,
} from "@/types/investigation-enums";

export {
  Classification,
  EnrichmentProvenance,
  GraphContextStrength,
  GraphEvaluationState,
  InvestigationStatus,
  InvestigationTrackingStatus,
  ModelStatus,
  RiskCategory,
  Severity,
  SEVERITY_ORDER,
  SignalCategory,
  SignalSeverity,
} from "@/types/investigation-enums";

export interface EvidenceSignal {
  id: string;
  category: SignalCategory;
  label: string;
  description: string;
  severity: SignalSeverity;
  /** Optional supporting detail, e.g. the raw value that triggered this signal. */
  detail?: string;
}

export interface StructuredReason {
  id: string;
  label: string;
  description: string;
  severity: SignalSeverity;
  /** Relative contribution to the risk score, 0-1. */
  weight: number;
}

/**
 * A single observed fact backing a finding (or the investigation as a
 * whole) — a fact, not a judgment. `source` names where it came from,
 * normalized to the same vocabulary the infrastructure graph uses
 * (`"dns"`, `"rdap"`, `"certificate_transparency"`, `"asn"`, `"target"`,
 * `"derived-from-observation"`) plus two evidence-only sources that aren't
 * provider calls at all: `"url_semantics"` and `"model"` — see
 * `lib/evidence-source.ts` for the display mapping.
 *
 * `entityId`/`relationshipId` cross-reference this evidence to the exact
 * `InfrastructureNode`/`InfrastructureEdge` id it's actually about, when —
 * and only when — a real graph entity backs it. Both are `undefined` for
 * evidence that isn't backed by a graph entity (a URL-semantics
 * observation about the hostname string itself, for instance) — never a
 * fabricated link. A consumer that looks one of these ids up against the
 * current graph and finds nothing (a stale reference, or a graph from a
 * different investigation) must degrade gracefully — see
 * `lib/evidence-view.ts`'s `resolveGraphReference`.
 */
export interface Evidence {
  /** Deterministic — `"FS-001-EV-1"`, `"FS-001-EV-2"`, ... — stable across identical re-runs. */
  id?: string;
  type: string;
  label: string;
  value: string;
  source?: string;
  /** When this specific fact was observed, if a real provider timestamp backs it. */
  observedAt?: string;
  entityId?: string;
  relationshipId?: string;
}

/**
 * A curated, human-facing finding: the unit the Key Findings section
 * renders. Distinct from `EvidenceSignal`, which is a raw per-check signal.
 */
export interface Finding {
  id: string;
  severity: Severity;
  title: string;
  description: string;
  evidence: Evidence[];
  whyItMatters: string;
  recommendation: string;
}

/**
 * Mirrors `domain.infrastructure.enums.NodeType` in the backend, verbatim —
 * the wire API serializes `node.type.value` directly, with no translation
 * layer (see `backend/src/domain/infrastructure/enums.py`'s module
 * docstring). `html_hash`/`favicon_hash` are reserved backend-side for
 * later content-hash clustering and are never actually emitted today, so
 * they're intentionally not part of this union yet — add them here only
 * once the backend actually produces them, not preemptively.
 */
export type InfrastructureNodeType = "domain" | "ip" | "asn" | "registrar" | "nameserver" | "tls_certificate";

/**
 * Where a node/edge's evidence actually came from — mirrors the backend's
 * `evidence_source` verbatim (see `backend/src/domain/infrastructure/models.py`).
 * `"target"` marks the subject domain itself (the analyst's own submitted
 * URL, not evidence from a provider); `"derived-from-observation"` marks a
 * relationship computed by comparing separately-observed facts rather than
 * reported directly by any single provider. `undefined`/absent means the
 * backend genuinely could not attribute a source — never a placeholder.
 */
export type EvidenceSource =
  | "dns"
  | "rdap"
  | "certificate_transparency"
  | "live_tls"
  | "asn"
  | "target"
  | "derived-from-observation";

/**
 * Whether a piece of graph evidence was genuinely observed. Distinct from
 * `EvidenceSource`, which only says *what kind* of evidence it is: DNS
 * evidence reads identically whether a resolver returned it or a simulator
 * invented it, and telling those apart is the entire purpose of this field.
 *
 * - `observed` — a real provider saw this, and it describes the present.
 * - `historical` — really observed, but by a log describing the past. A
 *   certificate-transparency entry proves a certificate was *issued*; it is
 *   not evidence of what the target is serving now.
 * - `simulated` — fabricated by a mock provider. Never a real-world fact,
 *   however plausible it looks.
 * - `derived` — computed by comparing other evidence, not reported by any
 *   single provider.
 * - `unavailable` — a provider was consulted and could not supply it.
 */
export type EvidenceStatus = "observed" | "historical" | "simulated" | "derived" | "unavailable";

/** Attached to every graph node and edge; never absent, never inferred client-side. */
export interface EvidenceProvenance {
  source: EvidenceSource;
  status: EvidenceStatus;
  /** The provider identity that supplied it — `"dns_resolver"`, `"crt_sh"`, `"live_tls"`, `"mock_dns"`. Absent only where no provider was involved: the submitted target, and derived facts. */
  provider?: string;
  observedAt?: string;
}

export interface InfrastructureNode {
  id: string;
  type: InfrastructureNodeType;
  label: string;
  /** Short sub-label shown under the node, e.g. an ASN number or country. */
  meta?: string;
  /** Whether this node is the subject URL's own domain. */
  isSubject?: boolean;
  severity?: SignalSeverity;
  /** When this entity was first observed. `undefined` when genuinely not available — never manufactured. */
  firstSeen?: string;
  /** When this entity was last (re-)observed. `undefined` when genuinely not available. */
  lastSeen?: string;
  /** Where this node's evidence came from and whether it was really observed. */
  provenance: EvidenceProvenance;
  /** The evidence category alone — exactly `provenance.source`, kept flat because grouping by it is common. */
  evidenceSource?: EvidenceSource;
  /** `type === "tls_certificate"` only: the certificate's crt.sh identifier, when crt.sh returned one. */
  certificateId?: string;
  /** `type === "tls_certificate"` only: how many SAN entries the certificate actually carried. */
  sanCount?: number;
  /** Live-TLS certificate nodes only: the leaf's SHA-256 fingerprint — its exact cryptographic identity. */
  fingerprintSha256?: string;
  /** Live-TLS certificate nodes only: the endpoint that served it. A hostname can resolve to many addresses, and they need not agree. */
  peerAddress?: string;
  /** Live-TLS certificate nodes only: the protocol actually negotiated, e.g. `"TLSv1.3"`. */
  negotiatedProtocol?: string;
}

/**
 * Mirrors `domain.infrastructure.enums.EdgeType`, verbatim — see
 * `InfrastructureNodeType`'s doc comment above for why there's no
 * translation layer. Each value names the actual directed relationship a
 * provider observed (e.g. `announced_by`: an IP is announced by an ASN),
 * not a same-type "these two share X" relationship — `structurally_identical_to`
 * is the one edge type that *is* a sibling-domain relationship, derived
 * from two domains sharing a certificate's SAN list.
 */
export type InfrastructureRelation =
  | "resolves_to"
  | "announced_by"
  | "registered_with"
  | "delegated_to"
  | "presents_cert"
  | "observed_in_ct"
  | "shares_san"
  | "structurally_identical_to";

export interface InfrastructureEdge {
  id: string;
  source: string;
  target: string;
  relation: InfrastructureRelation;
  label?: string;
  /** When this relationship was first observed. `undefined` when genuinely not available — never manufactured. */
  firstSeen?: string;
  /** When this relationship was last (re-)observed. `undefined` when genuinely not available. */
  lastSeen?: string;
  /** Where the evidence for this relationship came from and whether it was really observed. */
  provenance: EvidenceProvenance;
  /** The evidence category alone — exactly `provenance.source`. */
  evidenceSource?: EvidenceSource;
}

export interface InfrastructureGraph {
  nodes: InfrastructureNode[];
  edges: InfrastructureEdge[];
}

export interface CertificateInfo {
  issuer: string;
  subject: string;
  validFrom: string;
  validTo: string;
  serialNumber: string;
  isSelfSigned: boolean;
  daysUntilExpiry: number;
}

export interface DnsRecord {
  type: "A" | "AAAA" | "MX" | "TXT" | "NS" | "CNAME";
  value: string;
  ttl: number;
}

export interface RelatedDomain {
  domain: string;
  relation: InfrastructureRelation;
  riskCategory: RiskCategory;
}

export interface InvestigationSummary {
  registrar?: string;
  registeredOn?: string;
  domainAgeDays?: number;
  ipAddress?: string;
  asn?: string;
  asnOrganization?: string;
  country?: string;
  hostingProvider?: string;
  /**
   * How many *distinct* networks were observed announcing this domain's
   * addresses, across all of them.
   *
   * The hosting fields above all describe one address — the first one DNS
   * returned, the one `ipAddress` names. This exists so they cannot be read as
   * the whole picture: greater than one means `asn` is the primary address's
   * network and not the only one. Per-address attribution is in the
   * infrastructure graph's `announced_by` edges.
   */
  observedAsnCount?: number;
}

/** One enrichment provider call's real, measured outcome — see backend/src/services/enrichment/service.py's `_safe_call`. */
/**
 * What actually happened on one provider call.
 *
 * `success` alone could not separate "ran and found nothing" from "ran and
 * returned data", so a domain with no logged certificate and a broken
 * certificate lookup reported identically. `simulated` means no provider was
 * contacted at all, which makes the sub-millisecond timings alongside it
 * describe a function call rather than a round-trip.
 */
export type ProviderRunStatus = "ok" | "empty" | "failed" | "simulated";

export interface ProviderDiagnostic {
  provider: string;
  status: ProviderRunStatus;
  /** Derived from `status`, never set independently. True for `"empty"`: a lookup that completed and found nothing did not fail. */
  success: boolean;
  durationMs: number;
  errorCode?: string;
  /** How many records the provider returned, where that is a meaningful question (certificates from a CT log, DNS records). Absent where it is not. */
  recordCount?: number;
}

/**
 * Real, measured timing/status data about how an investigation was
 * produced — never estimated or fabricated. `modelLatencyStatus` is a
 * fixed `"not_deployed"` because no real detection model is wired into
 * this build yet; that's an honest statement, not a measurement.
 */
export interface InvestigationDiagnostics {
  providers: ProviderDiagnostic[];
  graphConstructionDurationMs: number;
  totalDurationMs: number;
  graphNodeCount: number;
  graphEdgeCount: number;
  modelLatencyStatus: "not_deployed";
}

/**
 * The complete, backend-agnostic result of investigating a single URL.
 */
export interface InvestigationResult {
  id: string;
  url: string;
  domain: string;
  status: InvestigationStatus;
  /** What the model believes this URL is. */
  classification: Classification;
  /** Which severity bucket the risk score falls into (see `RiskCategory`). */
  riskCategory: RiskCategory;
  /** 0-100, higher is riskier. */
  riskScore: number;
  /** 0-100, model's confidence in the verdict. */
  /**
   * Absent whenever no detector produced one, which is every investigation in
   * this build: the semantic and graph detectors are deterministic rule sets,
   * not trained models, and a rule set has no calibrated confidence. It used
   * to be `60 + (hash(hostname) % 35)`, rendered here as model confidence.
   */
  modelConfidence?: number;
  /** 0-100, how much corroborating evidence was available. */
  evidenceCoverage: number;
  /** 0-100, strength of the URL-semantics model's signal. */
  semanticScore: number;
  /** 0-100, strength of the infrastructure/graph model's signal. */
  graphSignal: number;
  /**
   * Whether there was any observed infrastructure for `graphSignal` to be a
   * finding about. `graphSignal: 0` is ambiguous alone — it is both "assessed,
   * nothing raised the score" and "every provider failed, so nothing was
   * assessed". Not a confidence and not a percentage.
   */
  graphEvaluationState: GraphEvaluationState;
  /** How much usable infrastructure context was available (not a safety signal). */
  graphContextStrength: GraphContextStrength;
  submittedAt: string;
  completedAt?: string;
  summary: string;
  infrastructure: InvestigationSummary;
  findings: Finding[];
  semanticSignals: EvidenceSignal[];
  infrastructureSignals: EvidenceSignal[];
  reasons: StructuredReason[];
  infrastructureGraph: InfrastructureGraph;
  /**
   * The certificate the target was observed *serving*, from a live TLS
   * handshake. Absent when the handshake did not happen or yielded nothing —
   * never filled in from `certificateTransparencyCertificate`, which is a
   * record of issuance history rather than of what is being served.
   */
  certificate?: CertificateInfo;
  /**
   * The most recent certificate a public CT log recorded for this domain.
   * Related to, and routinely different from, `certificate`: a domain that
   * has rotated CAs still has CT entries naming the previous issuer.
   */
  certificateTransparencyCertificate?: CertificateInfo;
  dnsRecords: DnsRecord[];
  /** A sample of related domains for display; see `relatedDomainsTotal` for the full count. */
  relatedDomains: RelatedDomain[];
  /** Total related domains found across the infrastructure graph (may exceed `relatedDomains.length`). */
  relatedDomainsTotal: number;
  /** Of the related domains, how many carry a Suspicious-or-worse risk category. */
  suspiciousNeighborsCount: number;
  /**
   * Whether the *detector* behind this assessment is a validated production
   * model — see `ModelStatus`. Always `Experimental` today.
   *
   * Replaces `isMock: true`, a hardcoded literal that claimed every result was
   * mock data. It was false after the mock purge, and it was answering the
   * wrong question anyway: every consumer rendered it as this
   * experimental/production distinction. Whether the *evidence* is real is
   * `enrichmentProvenance` below, and only that.
   */
  modelStatus: ModelStatus;
  /** Whether the infrastructure evidence in this result was really observed or fabricated — see `EnrichmentProvenance`. */
  enrichmentProvenance: EnrichmentProvenance;
  diagnostics: InvestigationDiagnostics;
}

export interface InvestigationRequest {
  url: string;
}

/**
 * The compact shape the investigation history list needs — never the full
 * graph/findings payload. See `GET /api/v1/investigations` in the backend.
 */
export interface InvestigationListItem {
  id: string;
  targetUrl: string;
  targetDomain: string;
  status: InvestigationTrackingStatus;
  verdict?: RiskCategory;
  riskScore?: number;
  findingCount: number;
  createdAt: string;
}

/**
 * A deterministic diff of two completed investigations' infrastructure
 * graphs of the SAME target — never a general multi-target analytics
 * system. `earlier`/`later` are assigned by comparing submission time, not
 * by which id the caller passed first. Nodes/edges are compared by their
 * canonical id (never by label), mirroring the backend's
 * `domain.investigation.comparison.compare_investigations` exactly — see
 * that module's docstring.
 *
 * This describes WHAT infrastructure changed. It never characterizes a
 * change as malicious — see `backend/README.md`'s "Investigation
 * comparison" section.
 */
export interface InvestigationComparison {
  targetDomain: string;
  earlierInvestigationId: string;
  earlierSubmittedAt: string;
  laterInvestigationId: string;
  laterSubmittedAt: string;
  addedNodes: InfrastructureNode[];
  removedNodes: InfrastructureNode[];
  unchangedNodeCount: number;
  addedEdges: InfrastructureEdge[];
  removedEdges: InfrastructureEdge[];
  unchangedEdgeCount: number;
}

/**
 * A generated security assessment report — a separate, derived artifact
 * built *from* a completed `InvestigationResult`, not a property of one.
 * Mirrors the backend's `SecurityReport` domain model
 * (`backend/src/domain/report/models.py`) field-for-field; see that
 * module's docstring for why the two stay decoupled. Built by
 * `services/investigation-service.ts`'s `generateReport` — either the real
 * backend's `ReportBuilder`, or `lib/report-builder.ts`'s TypeScript port
 * of it for the mock service.
 */
export interface ReportMetadata {
  reportId: string;
  investigationId: string;
  generatedAt: string;
  targetUrl: string;
  domain: string;
  verdict: RiskCategory;
  classification: Classification;
  riskScore?: number;
  reportVersion: string;
}

export interface Assessment {
  verdict: RiskCategory;
  classification: Classification;
  riskScore: number;
  /**
   * Absent whenever no detector produced one, which is every investigation in
   * this build: the semantic and graph detectors are deterministic rule sets,
   * not trained models, and a rule set has no calibrated confidence. It used
   * to be `60 + (hash(hostname) % 35)`, rendered here as model confidence.
   */
  modelConfidence?: number;
  evidenceCoverage: number;
  modelStatus: ModelStatus;
}

export interface ExecutiveSummary {
  narrative: string;
  findingsCount: number;
  relatedDomainsCount: number;
  evidenceCoverage: number;
  recommendedDisposition: string;
}

/** The report's own copy of a finding — see `ReportMetadata`'s doc comment on why reports don't reference `Finding` directly. */
export interface ReportFinding {
  id: string;
  severity: Severity;
  title: string;
  description: string;
  evidence: Evidence[];
  evidenceCount: number;
  whyItMatters: string;
  recommendation: string;
}

export interface GraphContextSummary {
  strength: GraphContextStrength;
  nodeCount: number;
  edgeCount: number;
  targetDegree: number;
  neighborCount: number;
  relatedDomainCount: number;
}

export interface InfrastructureAnalysis {
  graph: InfrastructureGraph;
  graphContext: GraphContextSummary;
  observations: string[];
}

export interface TechnicalEvidenceRow {
  label: string;
  /** `undefined`/absent means the renderer must show "Not available" — never a fabricated placeholder. */
  value?: string;
}

export interface TechnicalEvidenceSection {
  heading: string;
  rows: TechnicalEvidenceRow[];
}

export interface EvidenceSourceEntry {
  source: string;
  contribution: string;
}

export interface SecurityReport {
  metadata: ReportMetadata;
  executiveSummary: ExecutiveSummary;
  assessment: Assessment;
  findings: ReportFinding[];
  infrastructure: InfrastructureAnalysis;
  technicalEvidence: TechnicalEvidenceSection[];
  evidenceSources: EvidenceSourceEntry[];
  recommendation: string;
  disclaimers: string[];
}

/** The compact shape the Reports library needs — no findings/graph payload. */
export interface ReportSummary {
  reportId: string;
  investigationId: string;
  generatedAt: string;
  targetUrl: string;
  domain: string;
  verdict: RiskCategory;
  riskScore?: number;
  findingsCount: number;
  reportVersion: string;
}
