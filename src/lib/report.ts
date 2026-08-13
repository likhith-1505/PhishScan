import { CLASSIFICATION_DISPLAY, RISK_CATEGORY_DISPLAY } from "@/lib/risk";
import { InvestigationResult } from "@/types/investigation";

/**
 * Renders an investigation result as a markdown security assessment report.
 *
 * Shared by every `InvestigationService` implementation — report formatting
 * is presentation logic over a completed `InvestigationResult`, independent
 * of whether that result came from the mock generator or a real backend.
 */
export function buildReportMarkdown(investigation: InvestigationResult): string {
  const riskCategory = RISK_CATEGORY_DISPLAY[investigation.riskCategory];
  const classification = CLASSIFICATION_DISPLAY[investigation.classification];
  const lines: string[] = [
    `# Security Assessment — ${investigation.domain}`,
    "",
    `**Classification:** ${classification.label}  `,
    `**Risk category:** ${riskCategory.label}  `,
    `**Risk score:** ${investigation.riskScore}/100  `,
    `**Model confidence:** ${investigation.modelConfidence}%  `,
    `**Evidence coverage:** ${investigation.evidenceCoverage}%  `,
    "",
    "## Summary",
    investigation.summary,
    "",
    "## Key Findings",
    ...investigation.findings.map((f) => `- **[${f.severity}] ${f.title}** — ${f.description}`),
    "",
    "## Why It Was Flagged",
    ...investigation.reasons.map((r) => `- **${r.label}** — ${r.description}`),
    "",
    "## Semantic Signals",
    ...investigation.semanticSignals.map((s) => `- [${s.severity}] ${s.label} — ${s.description}`),
    "",
    "## Infrastructure Signals",
    ...investigation.infrastructureSignals.map((s) => `- [${s.severity}] ${s.label} — ${s.description}`),
    "",
    "## Infrastructure Overview",
    `- IP address: ${investigation.infrastructure.ipAddress ?? "unknown"}`,
    `- ASN: ${investigation.infrastructure.asn ?? "unknown"} (${investigation.infrastructure.asnOrganization ?? "unknown"})`,
    `- Registrar: ${investigation.infrastructure.registrar ?? "unknown"}`,
    `- Domain age: ${investigation.infrastructure.domainAgeDays ?? "unknown"} day(s)`,
    "",
    "---",
    "_This report was generated from mock data for product demonstration purposes and does not reflect a real security analysis._",
  ];
  return lines.join("\n");
}
