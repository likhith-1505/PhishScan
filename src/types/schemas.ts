import { z } from "zod";
// Imported from the values module directly, never through the re-export in
// `investigation.ts`: every `z.enum(...)` below runs at module-evaluation
// time, so these bindings must already be initialized when this file is
// first evaluated. See `investigation-enums.ts` for the failure this avoids.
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

/**
 * Zod mirror of the domain model in `types/investigation.ts`.
 *
 * `MockInvestigationService` parses its own generated data through
 * `investigationResultSchema` before returning it — not because the mock
 * generator is untrusted, but so the exact contract a real backend must
 * satisfy is defined once, in code, and already exercised end-to-end. A
 * future HTTP-backed `InvestigationService` should parse its response
 * through this same schema rather than trusting the network boundary.
 */

const percent = z.number().min(0).max(100);

/**
 * "Absent" over the wire, accepting BOTH shapes JSON legitimately uses for
 * it: the field omitted entirely, or present as an explicit `null`.
 *
 * The full-result and single-report routes serialize with FastAPI's
 * `response_model_exclude_none`, so an absent field is simply missing there
 * — plain `.optional()` is right for those. The two *list* routes carry
 * records that genuinely have no verdict/score yet (a queued/running/failed
 * investigation), and a JSON API emitting `null` for those is not a
 * contract violation. Parsing it as a hard error failed the entire list
 * rather than the one entry, so a single failed investigation blanked out
 * history. Normalized back to `undefined` so the domain types stay
 * `T | undefined` and never grow a third "null" state.
 */
function absentable<T extends z.ZodTypeAny>(schema: T) {
  return schema.nullish().transform((value) => value ?? undefined);
}

const evidenceSchema = z.object({
  id: z.string().optional(),
  type: z.string(),
  label: z.string(),
  value: z.string(),
  source: z.string().optional(),
  observedAt: z.string().optional(),
  entityId: z.string().optional(),
  relationshipId: z.string().optional(),
});

const findingSchema = z.object({
  id: z.string(),
  severity: z.enum(Severity),
  title: z.string(),
  description: z.string(),
  evidence: z.array(evidenceSchema),
  whyItMatters: z.string(),
  recommendation: z.string(),
});

const evidenceSignalSchema = z.object({
  id: z.string(),
  category: z.enum(SignalCategory),
  label: z.string(),
  description: z.string(),
  severity: z.enum(SignalSeverity),
  detail: z.string().optional(),
});

const structuredReasonSchema = z.object({
  id: z.string(),
  label: z.string(),
  description: z.string(),
  severity: z.enum(SignalSeverity),
  weight: z.number().min(0).max(1),
});

const evidenceSourceSchema = z.enum([
  "dns",
  "rdap",
  "certificate_transparency",
  "live_tls",
  "asn",
  "target",
  "derived-from-observation",
]);

/**
 * Present on every node and edge. `.catch()` on the status specifically:
 * an unrecognised status from a newer backend must degrade to "we cannot
 * vouch for this", never to "observed" — failing open here would be the
 * exact bug this field exists to prevent.
 */
const evidenceProvenanceSchema = z.object({
  source: evidenceSourceSchema,
  status: z.enum(["observed", "historical", "simulated", "derived", "unavailable"]).catch("unavailable"),
  provider: z.string().nullish().transform((v) => v ?? undefined),
  observedAt: z.string().nullish().transform((v) => v ?? undefined),
});

const infrastructureNodeSchema = z.object({
  id: z.string(),
  type: z.enum(["domain", "ip", "asn", "registrar", "nameserver", "tls_certificate"]),
  label: z.string(),
  meta: z.string().optional(),
  isSubject: z.boolean().optional(),
  severity: z.enum(SignalSeverity).optional(),
  firstSeen: z.string().optional(),
  lastSeen: z.string().optional(),
  provenance: evidenceProvenanceSchema,
  evidenceSource: evidenceSourceSchema.optional(),
  certificateId: z.string().optional(),
  sanCount: z.number().nonnegative().optional(),
  fingerprintSha256: z.string().optional(),
  peerAddress: z.string().optional(),
  negotiatedProtocol: z.string().optional(),
});

const infrastructureEdgeSchema = z.object({
  id: z.string(),
  source: z.string(),
  target: z.string(),
  relation: z.enum([
    "resolves_to",
    "announced_by",
    "registered_with",
    "delegated_to",
    "presents_cert",
    "observed_in_ct",
    "shares_san",
    "structurally_identical_to",
  ]),
  label: z.string().optional(),
  firstSeen: z.string().optional(),
  lastSeen: z.string().optional(),
  provenance: evidenceProvenanceSchema,
  evidenceSource: evidenceSourceSchema.optional(),
});

const certificateInfoSchema = z.object({
  issuer: z.string(),
  subject: z.string(),
  validFrom: z.string(),
  validTo: z.string(),
  serialNumber: z.string(),
  isSelfSigned: z.boolean(),
  daysUntilExpiry: z.number(),
});

const dnsRecordSchema = z.object({
  type: z.enum(["A", "AAAA", "MX", "TXT", "NS", "CNAME"]),
  value: z.string(),
  ttl: z.number().nonnegative(),
});

const relatedDomainSchema = z.object({
  domain: z.string(),
  relation: infrastructureEdgeSchema.shape.relation,
  riskCategory: z.enum(RiskCategory),
});

const infrastructureGraphSchema = z.object({
  nodes: z.array(infrastructureNodeSchema),
  edges: z.array(infrastructureEdgeSchema),
});

const investigationSummarySchema = z.object({
  registrar: z.string().optional(),
  registeredOn: z.string().optional(),
  domainAgeDays: z.number().optional(),
  ipAddress: z.string().optional(),
  asn: z.string().optional(),
  asnOrganization: z.string().optional(),
  country: z.string().optional(),
  hostingProvider: z.string().optional(),
  // Absent on records persisted before this field existed; those cannot say
  // how many networks were observed, and 0 reads as "not reported" rather
  // than asserting a count that was never measured.
  observedAsnCount: z.number().nonnegative().optional(),
});

const providerDiagnosticSchema = z.object({
  provider: z.string(),
  // `.catch()` so an unrecognised status from a newer backend degrades to
  // "we cannot characterise this run" rather than to "ok" — failing open here
  // would reassert exactly the ambiguity this field removes. Records
  // persisted before the field existed have no status either, and `failed`
  // would libel them, so the fallback is derived from `success` below.
  status: z.enum(["ok", "empty", "failed", "simulated"]).optional(),
  success: z.boolean(),
  durationMs: z.number().nonnegative(),
  errorCode: z.string().optional(),
  recordCount: z.number().nonnegative().optional(),
}).transform((p) => ({
  ...p,
  status: p.status ?? (p.success ? ("ok" as const) : ("failed" as const)),
}));

const investigationDiagnosticsSchema = z.object({
  providers: z.array(providerDiagnosticSchema),
  graphConstructionDurationMs: z.number().nonnegative(),
  totalDurationMs: z.number().nonnegative(),
  graphNodeCount: z.number().nonnegative(),
  graphEdgeCount: z.number().nonnegative(),
  modelLatencyStatus: z.literal("not_deployed"),
});

export const investigationResultSchema = z.object({
  id: z.string(),
  url: z.string(),
  domain: z.string(),
  status: z.enum(InvestigationStatus),
  classification: z.enum(Classification),
  riskCategory: z.enum(RiskCategory),
  riskScore: percent,
  modelConfidence: absentable(percent),
  evidenceCoverage: percent,
  semanticScore: percent,
  graphSignal: percent,
  graphEvaluationState: z.enum(GraphEvaluationState),
  graphContextStrength: z.enum(GraphContextStrength),
  submittedAt: z.string(),
  completedAt: z.string().optional(),
  summary: z.string(),
  infrastructure: investigationSummarySchema,
  findings: z.array(findingSchema),
  semanticSignals: z.array(evidenceSignalSchema),
  infrastructureSignals: z.array(evidenceSignalSchema),
  reasons: z.array(structuredReasonSchema),
  infrastructureGraph: infrastructureGraphSchema,
  certificate: certificateInfoSchema.optional(),
  certificateTransparencyCertificate: certificateInfoSchema.optional(),
  dnsRecords: z.array(dnsRecordSchema),
  relatedDomains: z.array(relatedDomainSchema),
  relatedDomainsTotal: z.number().nonnegative(),
  suspiciousNeighborsCount: z.number().nonnegative(),
  // Absent on records persisted before this field existed; those predate any
  // validated model, so Experimental is the accurate reading rather than a
  // fallback that invents optimism.
  modelStatus: z.enum(ModelStatus).catch(ModelStatus.Experimental).default(ModelStatus.Experimental),
  // Absent on records persisted before this field existed — those genuinely
  // cannot be characterized either way, so they read as Unknown rather than
  // being assumed observed.
  enrichmentProvenance: z.enum(EnrichmentProvenance).catch(EnrichmentProvenance.Unknown).default(EnrichmentProvenance.Unknown),
  diagnostics: investigationDiagnosticsSchema,
});

export const investigationListItemSchema = z.object({
  id: z.string(),
  targetUrl: z.string(),
  targetDomain: z.string(),
  status: z.enum(InvestigationTrackingStatus),
  verdict: absentable(z.enum(RiskCategory)),
  riskScore: absentable(percent),
  findingCount: z.number().nonnegative(),
  createdAt: z.string(),
});

// -- InvestigationComparison ---------------------------------------------
//
// Mirrors `backend/src/api/schemas/comparison.py`'s wire contract
// field-for-field. See `types/investigation.ts`'s `InvestigationComparison`
// doc comment for what this represents and what it deliberately does not
// claim.

export const investigationComparisonSchema = z.object({
  targetDomain: z.string(),
  earlierInvestigationId: z.string(),
  earlierSubmittedAt: z.string(),
  laterInvestigationId: z.string(),
  laterSubmittedAt: z.string(),
  addedNodes: z.array(infrastructureNodeSchema),
  removedNodes: z.array(infrastructureNodeSchema),
  unchangedNodeCount: z.number().nonnegative(),
  addedEdges: z.array(infrastructureEdgeSchema),
  removedEdges: z.array(infrastructureEdgeSchema),
  unchangedEdgeCount: z.number().nonnegative(),
});

// -- SecurityReport ------------------------------------------------------
//
// Mirrors `backend/src/api/schemas/report.py`'s wire contract field-for-
// field, the same discipline `investigationResultSchema` above follows for
// `InvestigationResult`. Both `HttpInvestigationService` and the mock
// report builder (`lib/report-builder.ts`) validate through this.

const reportMetadataSchema = z.object({
  reportId: z.string(),
  investigationId: z.string(),
  generatedAt: z.string(),
  targetUrl: z.string(),
  domain: z.string(),
  verdict: z.enum(RiskCategory),
  classification: z.enum(Classification),
  riskScore: percent.optional(),
  reportVersion: z.string(),
});

const assessmentSchema = z.object({
  verdict: z.enum(RiskCategory),
  classification: z.enum(Classification),
  riskScore: percent,
  modelConfidence: absentable(percent),
  evidenceCoverage: percent,
  modelStatus: z.enum(ModelStatus),
});

const executiveSummarySchema = z.object({
  narrative: z.string(),
  findingsCount: z.number().nonnegative(),
  relatedDomainsCount: z.number().nonnegative(),
  evidenceCoverage: percent,
  recommendedDisposition: z.string(),
});

const reportFindingSchema = z.object({
  id: z.string(),
  severity: z.enum(Severity),
  title: z.string(),
  description: z.string(),
  evidence: z.array(evidenceSchema),
  evidenceCount: z.number().nonnegative(),
  whyItMatters: z.string(),
  recommendation: z.string(),
});

const graphContextSummarySchema = z.object({
  strength: z.enum(GraphContextStrength),
  nodeCount: z.number().nonnegative(),
  edgeCount: z.number().nonnegative(),
  targetDegree: z.number().nonnegative(),
  neighborCount: z.number().nonnegative(),
  relatedDomainCount: z.number().nonnegative(),
});

const infrastructureAnalysisSchema = z.object({
  graph: infrastructureGraphSchema,
  graphContext: graphContextSummarySchema,
  observations: z.array(z.string()),
});

const technicalEvidenceRowSchema = z.object({
  label: z.string(),
  value: z.string().optional(),
});

const technicalEvidenceSectionSchema = z.object({
  heading: z.string(),
  rows: z.array(technicalEvidenceRowSchema),
});

const evidenceSourceEntrySchema = z.object({
  source: z.string(),
  contribution: z.string(),
});

export const securityReportSchema = z.object({
  metadata: reportMetadataSchema,
  executiveSummary: executiveSummarySchema,
  assessment: assessmentSchema,
  findings: z.array(reportFindingSchema),
  infrastructure: infrastructureAnalysisSchema,
  technicalEvidence: z.array(technicalEvidenceSectionSchema),
  evidenceSources: z.array(evidenceSourceEntrySchema),
  recommendation: z.string(),
  disclaimers: z.array(z.string()),
});

export const reportSummarySchema = z.object({
  reportId: z.string(),
  investigationId: z.string(),
  generatedAt: z.string(),
  targetUrl: z.string(),
  domain: z.string(),
  verdict: z.enum(RiskCategory),
  riskScore: absentable(percent),
  findingsCount: z.number().nonnegative(),
  reportVersion: z.string(),
});
