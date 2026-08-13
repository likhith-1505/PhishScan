import { z } from "zod";
import {
  Classification,
  GraphContextStrength,
  InvestigationStatus,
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
  type: z.enum(["domain", "ip", "asn", "registrar", "certificate", "nameserver"]),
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
    "shares_asn",
    "shares_certificate",
    "shares_registrar",
    "shares_nameserver",
    "related_domain",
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
  infrastructureGraph: z.object({
    nodes: z.array(infrastructureNodeSchema),
    edges: z.array(infrastructureEdgeSchema),
  }),
  certificate: certificateInfoSchema.optional(),
  dnsRecords: z.array(dnsRecordSchema),
  relatedDomains: z.array(relatedDomainSchema),
  relatedDomainsTotal: z.number().nonnegative(),
  suspiciousNeighborsCount: z.number().nonnegative(),
  isMock: z.literal(true),
});
