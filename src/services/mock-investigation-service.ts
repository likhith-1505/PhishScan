import { generateAndValidateMockInvestigation } from "@/mocks/investigations";
import { DEMO_INVESTIGATION, DEMO_INVESTIGATION_ID, DEMO_INVESTIGATION_URL } from "@/mocks/demo-investigation";
import { buildReportText, buildSecurityReport } from "@/lib/report-builder";
import {
  InvestigationComparison,
  InvestigationListItem,
  InvestigationResult,
  InvestigationTrackingStatus,
  ReportSummary,
  SecurityReport,
} from "@/types/investigation";
import { securityReportSchema } from "@/types/schemas";
import { MOCK_INVESTIGATION_DURATION_MS } from "@/lib/investigation-progress";
import { ComparisonTargetMismatchError, compareInvestigationResults } from "@/lib/investigation-comparison";
import { InvestigationService, InvestigationServiceError } from "./investigation-service";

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
  private order: string[] = [];
  private reports = new Map<string, SecurityReport>();
  private reportOrder: string[] = [];

  private delay(ms: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  async investigate(url: string): Promise<InvestigationResult> {
    // Simulate realistic backend analysis latency — see lib/investigation-progress.ts.
    await this.delay(MOCK_INVESTIGATION_DURATION_MS);
    // The one hand-crafted demo case (see mocks/demo-investigation.ts) —
    // recognized by its fixed URL, returned as-is rather than run through
    // the hash-seeded generator, and deliberately never added to
    // `this.order`/`this.cache`'s normal flow below so it can never surface
    // in `listInvestigations()` alongside real investigation history.
    if (url === DEMO_INVESTIGATION_URL) {
      this.cache.set(DEMO_INVESTIGATION.id, DEMO_INVESTIGATION);
      return DEMO_INVESTIGATION;
    }
    const result = generateAndValidateMockInvestigation(url);
    this.cache.set(result.id, result);
    this.order.push(result.id);
    return result;
  }

  async getInvestigation(id: string): Promise<InvestigationResult | null> {
    await this.delay(150);
    if (id === DEMO_INVESTIGATION_ID) {
      // Populate the cache too (not `order`, so it's still excluded from
      // history) so report generation works regardless of whether the demo
      // was reached via `?id=` directly or via `investigate()` first.
      this.cache.set(DEMO_INVESTIGATION.id, DEMO_INVESTIGATION);
      return DEMO_INVESTIGATION;
    }
    return this.cache.get(id) ?? null;
  }

  async listInvestigations(): Promise<InvestigationListItem[]> {
    await this.delay(150);
    return [...this.order]
      .reverse()
      .map((id) => this.cache.get(id))
      .filter((result): result is InvestigationResult => Boolean(result))
      .map((result) => ({
        id: result.id,
        targetUrl: result.url,
        targetDomain: result.domain,
        // The mock generator always completes synchronously — there is no
        // queued/running state to represent client-side.
        status: InvestigationTrackingStatus.Completed,
        verdict: result.riskCategory,
        riskScore: result.riskScore,
        findingCount: result.findings.length,
        createdAt: result.submittedAt,
      }));
  }

  async compareInvestigations(investigationId: string, otherId: string): Promise<InvestigationComparison> {
    await this.delay(150);
    const a = this.cache.get(investigationId);
    const b = this.cache.get(otherId);
    if (!a) throw new InvestigationServiceError(`No cached investigation found for id "${investigationId}"`);
    if (!b) throw new InvestigationServiceError(`No cached investigation found for id "${otherId}"`);
    try {
      return compareInvestigationResults(a, b);
    } catch (error) {
      if (error instanceof ComparisonTargetMismatchError) {
        throw new InvestigationServiceError(error.message);
      }
      throw error;
    }
  }

  async generateReport(investigationId: string): Promise<SecurityReport> {
    await this.delay(900);
    const investigation = this.cache.get(investigationId);
    if (!investigation) {
      throw new InvestigationServiceError(`No cached investigation found for id "${investigationId}"`);
    }
    // Validated through the same schema `HttpInvestigationService` validates
    // a real backend response against — see mocks/investigations.ts for why
    // the mock generator holds itself to the real contract.
    const report = buildSecurityReport(investigation);
    securityReportSchema.parse(report);
    if (!this.reports.has(report.metadata.reportId)) this.reportOrder.push(report.metadata.reportId);
    this.reports.set(report.metadata.reportId, report);
    return report;
  }

  async getReport(reportId: string): Promise<SecurityReport | null> {
    await this.delay(150);
    return this.reports.get(reportId) ?? null;
  }

  async listReports(): Promise<ReportSummary[]> {
    await this.delay(150);
    return [...this.reportOrder]
      .reverse()
      .map((id) => this.reports.get(id))
      .filter((report): report is SecurityReport => Boolean(report))
      .map((report) => ({
        reportId: report.metadata.reportId,
        investigationId: report.metadata.investigationId,
        generatedAt: report.metadata.generatedAt,
        targetUrl: report.metadata.targetUrl,
        domain: report.metadata.domain,
        verdict: report.metadata.verdict,
        riskScore: report.metadata.riskScore,
        findingsCount: report.findings.length,
        reportVersion: report.metadata.reportVersion,
      }));
  }

  async downloadReport(reportId: string): Promise<{ blob: Blob; filename: string }> {
    const report = this.reports.get(reportId);
    if (!report) {
      throw new InvestigationServiceError(`No cached report found for id "${reportId}"`);
    }
    const text = buildReportText(report);
    return {
      blob: new Blob([text], { type: "text/plain" }),
      filename: `phishscan-report-${report.metadata.domain}.txt`,
    };
  }
}
