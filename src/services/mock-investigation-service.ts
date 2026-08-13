import { generateAndValidateMockInvestigation } from "@/mocks/investigations";
import { buildReportMarkdown } from "@/lib/report";
import { InvestigationResult, SecurityReport } from "@/types/investigation";
import { MOCK_INVESTIGATION_DURATION_MS } from "@/lib/investigation-progress";
import { InvestigationService } from "./investigation-service";

/**
 * Mock implementation of InvestigationService.
 *
 * MOCK DATA ONLY — simulates network latency and returns deterministic,
 * fabricated results, entirely client-side. Used when no backend API base
 * URL is configured; see `investigation-service.instance.ts` for where the
 * choice between this and `HttpInvestigationService` is made.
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
