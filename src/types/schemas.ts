import { z } from "zod";
import {
  Classification,
  GraphContextStrength,
  InvestigationStatus,
  ModelStatus,
  RiskCategory,
  Severity,
  SignalCategory,
  SignalSeverity,
} from "@/types/investigation";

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

const evidenceSchema = z.object({
  type: z.string(),
  label: z.string(),
  value: z.string(),
  source: z.string().optional(),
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

const infrastructureNodeSchema = z.object({
  id: z.string(),
  type: z.enum(["domain", "ip", "asn", "registrar", "nameserver", "tls_certificate"]),
  label: z.string(),
  meta: z.string().optional(),
  isSubject: z.boolean().optional(),
  severity: z.enum(SignalSeverity).optional(),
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
    "shares_san",
    "structurally_identical_to",
  ]),
  label: z.string().optional(),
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
});

export const investigationResultSchema = z.object({
  id: z.string(),
  url: z.string(),
  domain: z.string(),
  status: z.enum(InvestigationStatus),
  classification: z.enum(Classification),
  riskCategory: z.enum(RiskCategory),
  riskScore: percent,
  modelConfidence: percent,
  evidenceCoverage: percent,
  semanticScore: percent,
  graphSignal: percent,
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
  dnsRecords: z.array(dnsRecordSchema),
  relatedDomains: z.array(relatedDomainSchema),
  relatedDomainsTotal: z.number().nonnegative(),
  suspiciousNeighborsCount: z.number().nonnegative(),
  isMock: z.literal(true),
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
  modelConfidence: percent,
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
  riskScore: percent.optional(),
  findingsCount: z.number().nonnegative(),
  reportVersion: z.string(),
});
