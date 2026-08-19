/**
 * Domain model for PhishScan investigations.
 *
 * This module intentionally has zero knowledge of how results are produced
 * (mock data today, a machine-learning backend later). UI code should only
 * ever depend on the types in this file, never on service/transport details.
 */

/**
 * The overall risk category derived from a URL's risk score, ordered from
 * least to most severe. This is a UI presentation bucket, not a claim of a
 * scientifically validated threshold.
 *
 * Numeric severity ordering is derived from this array, not hard-coded
 * elsewhere, so keep the order authoritative.
 */
export enum RiskCategory {
  Low = "low",
  Guarded = "guarded",
  Suspicious = "suspicious",
  HighRisk = "high_risk",
  Critical = "critical",
}

/** Authoritative severity ordering, least to most severe. */
export const RISK_CATEGORY_ORDER: readonly RiskCategory[] = [
  RiskCategory.Low,
  RiskCategory.Guarded,
  RiskCategory.Suspicious,
  RiskCategory.HighRisk,
  RiskCategory.Critical,
] as const;

/**
 * The model's high-level classification of the URL. This is distinct from
 * `RiskCategory`: classification is "what we believe this is", while risk
 * category is "how severe the score is". The two are correlated but not
 * interchangeable — a `Suspicious` classification can still land in a
 * `HighRisk` score bucket, for example.
 */
export enum Classification {
  Legitimate = "legitimate",
  Suspicious = "suspicious",
  Phishing = "phishing",
}

/**
 * Severity used for individual signals/reasons, which is a superset of
 * RiskCategory (a single signal can also be purely informational).
 */
export enum SignalSeverity {
  Info = "info",
  Low = "low",
  Suspicious = "suspicious",
  HighRisk = "high_risk",
  Critical = "critical",
}

/**
 * Severity used for structured Findings. Deliberately a distinct vocabulary
 * from `SignalSeverity` (findings use "Medium", not "Suspicious") — findings
 * are a curated, human-facing summary rather than a raw signal feed.
 */
export enum Severity {
  Low = "low",
  Medium = "medium",
  High = "high",
  Critical = "critical",
}

/** Authoritative severity ordering for findings, least to most severe. */
export const SEVERITY_ORDER: readonly Severity[] = [
  Severity.Low,
  Severity.Medium,
  Severity.High,
  Severity.Critical,
] as const;

/**
 * How much usable infrastructure information (DNS, certificates, hosting
 * history, related domains, ...) was actually available for this
 * investigation. Limited context is a statement about data availability,
 * not a statement about safety.
 */
export enum GraphContextStrength {
  Limited = "limited",
  Moderate = "moderate",
  Rich = "rich",
}

export enum InvestigationStatus {
  Idle = "idle",
  Pending = "pending",
  InProgress = "in_progress",
  Completed = "completed",
  Failed = "failed",
}

export enum SignalCategory {
  UrlSemantics = "url_semantics",
  Infrastructure = "infrastructure",
  Certificate = "certificate",
  Dns = "dns",
  Reputation = "reputation",
}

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
  | "asn"
  | "target"
  | "derived-from-observation";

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
  /** Which provider category this node's evidence came from; see `EvidenceSource`. */
  evidenceSource?: EvidenceSource;
  /** `type === "tls_certificate"` only: the certificate's crt.sh identifier, when crt.sh returned one. */
  certificateId?: string;
  /** `type === "tls_certificate"` only: how many SAN entries the certificate actually carried. */
  sanCount?: number;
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
  /** Which provider observed this relationship directly, or `"derived-from-observation"` if computed from separately-observed facts; see `EvidenceSource`. */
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
}

/** One enrichment provider call's real, measured outcome — see backend/src/services/enrichment/service.py's `_safe_call`. */
export interface ProviderDiagnostic {
  provider: string;
  success: boolean;
  durationMs: number;
  errorCode?: string;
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
  modelConfidence: number;
  /** 0-100, how much corroborating evidence was available. */
  evidenceCoverage: number;
  /** 0-100, strength of the URL-semantics model's signal. */
  semanticScore: number;
  /** 0-100, strength of the infrastructure/graph model's signal. */
  graphSignal: number;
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
  certificate?: CertificateInfo;
  dnsRecords: DnsRecord[];
  /** A sample of related domains for display; see `relatedDomainsTotal` for the full count. */
  relatedDomains: RelatedDomain[];
  /** Total related domains found across the infrastructure graph (may exceed `relatedDomains.length`). */
  relatedDomainsTotal: number;
  /** Of the related domains, how many carry a Suspicious-or-worse risk category. */
  suspiciousNeighborsCount: number;
  /** True when this record was produced by mock data, not a real backend. */
  isMock: true;
  diagnostics: InvestigationDiagnostics;
}

export interface InvestigationRequest {
  url: string;
}

/**
 * The job-tracking status of an `Investigation` record — distinct from
 * `InvestigationStatus` above, which is the terminal `status` field
 * embedded in a completed *result*. Mirrors the backend's
 * `domain.investigation.enums.InvestigationStatus` (the tracking-record
 * enum, not the result one) verbatim.
 */
export enum InvestigationTrackingStatus {
  Queued = "queued",
  Running = "running",
  Completed = "completed",
  Failed = "failed",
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
 * Whether the assessment behind a report came from a validated production
 * model. Today this is always `Experimental` — see `InvestigationResult.isMock`.
 */
export enum ModelStatus {
  Experimental = "experimental",
  Production = "production",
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
  modelConfidence: number;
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
