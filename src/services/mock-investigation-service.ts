import { generateAndValidateMockInvestigation } from "@/mocks/investigations";
import { InvestigationResult, SecurityReport } from "@/types/investigation";
import { CLASSIFICATION_DISPLAY, RISK_CATEGORY_DISPLAY } from "@/lib/risk";
import { MOCK_INVESTIGATION_DURATION_MS } from "@/lib/investigation-progress";
import { InvestigationService } from "./investigation-service";

/**
 * Mock implementation of InvestigationService.
 *
 * MOCK DATA ONLY — simulates network latency and returns deterministic,
 * fabricated results. This is the implementation used throughout the app
 * today; see `investigation-service.instance.ts` for where it is wired in.
 */
export class MockInvestigationService implements InvestigationService {
  private cache = new Map<string, InvestigationResult>();

  private delay(ms: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  async investigate(url: string): Promise<InvestigationResult> {
    // Simulate realistic backend analysis latency. Kept in sync with the
    // `InvestigationLoading` progress checklist via a shared constant so the
    // UI never claims a stage finished before this "backend" actually got
    // there — see lib/investigation-progress.ts.
    await this.delay(MOCK_INVESTIGATION_DURATION_MS);
    const result = generateAndValidateMockInvestigation(url);
    this.cache.set(result.id, result);
    return result;
  }

  async getInvestigation(id: string): Promise<InvestigationResult | null> {
    await this.delay(150);
    return this.cache.get(id) ?? null;
  }

  async generateReport(investigationId: string): Promise<SecurityReport> {
    await this.delay(900);
    const investigation = this.cache.get(investigationId);
    if (!investigation) {
      throw new Error(`No cached investigation found for id "${investigationId}"`);
    }
    return {
      id: `report_${investigationId}`,
      investigationId,
      generatedAt: new Date().toISOString(),
      title: `Security Assessment — ${investigation.domain}`,
      markdown: buildReportMarkdown(investigation),
    };
  }
}

function buildReportMarkdown(investigation: InvestigationResult): string {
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
