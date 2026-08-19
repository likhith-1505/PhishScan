import {
  investigationComparisonSchema,
  investigationListItemSchema,
  investigationResultSchema,
  reportSummarySchema,
  securityReportSchema,
} from "@/types/schemas";
import {
  InvestigationComparison,
  InvestigationListItem,
  InvestigationResult,
  ReportSummary,
  SecurityReport,
} from "@/types/investigation";
import { InvestigationService, InvestigationServiceError } from "./investigation-service";

interface ApiErrorBody {
  error?: { code?: string; message?: string };
}

/**
 * Talks to the real PhishScan investigation API (see `backend/`).
 *
 * Every response is validated through `investigationResultSchema` (or
 * `securityReportSchema`/`reportSummarySchema` for reports) before it
 * reaches a component — the same contract the mock generator validates
 * itself against — so a backend contract drift fails loudly here instead
 * of silently rendering `undefined` somewhere in the UI.
 */
export class HttpInvestigationService implements InvestigationService {
  private cache = new Map<string, InvestigationResult>();

  constructor(private readonly baseUrl: string) {}

  async investigate(url: string): Promise<InvestigationResult> {
    const response = await this.request(`${this.baseUrl}/api/v1/investigations`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    const result = await this.parseJson(response, investigationResultSchema, "investigation");
    this.cache.set(result.id, result);
    return result;
  }

  async getInvestigation(id: string): Promise<InvestigationResult | null> {
    const response = await this.request(`${this.baseUrl}/api/v1/investigations/${encodeURIComponent(id)}`);
    if (response.status === 404) return null;
    const result = await this.parseJson(response, investigationResultSchema, "investigation");
    this.cache.set(result.id, result);
    return result;
  }

  async listInvestigations(): Promise<InvestigationListItem[]> {
    const response = await this.request(`${this.baseUrl}/api/v1/investigations`);
    return this.parseJson(response, investigationListItemSchema.array(), "investigation history");
  }

  async compareInvestigations(investigationId: string, otherId: string): Promise<InvestigationComparison> {
    const response = await this.request(
      `${this.baseUrl}/api/v1/investigations/${encodeURIComponent(investigationId)}/compare/${encodeURIComponent(otherId)}`,
    );
    return this.parseJson(response, investigationComparisonSchema, "investigation comparison");
  }

  async generateReport(investigationId: string): Promise<SecurityReport> {
    const response = await this.request(
      `${this.baseUrl}/api/v1/investigations/${encodeURIComponent(investigationId)}/reports`,
      { method: "POST" },
    );
    return this.parseJson(response, securityReportSchema, "report");
  }

  async getReport(reportId: string): Promise<SecurityReport | null> {
    const response = await this.request(`${this.baseUrl}/api/v1/reports/${encodeURIComponent(reportId)}`);
    if (response.status === 404) return null;
    return this.parseJson(response, securityReportSchema, "report");
  }

  async listReports(): Promise<ReportSummary[]> {
    const response = await this.request(`${this.baseUrl}/api/v1/reports`);
    const body: unknown = await response.json().catch(() => null);
    if (!response.ok) throw this.errorFor(response, body);
    const parsed = reportSummarySchema.array().safeParse(body);
    if (!parsed.success) {
      throw new InvestigationServiceError(
        "The reports API returned a response that doesn't match the expected contract.",
        parsed.error,
      );
    }
    return parsed.data;
  }

  async downloadReport(reportId: string): Promise<{ blob: Blob; filename: string }> {
    const response = await this.request(`${this.baseUrl}/api/v1/reports/${encodeURIComponent(reportId)}/download`);
    if (!response.ok) {
      const body: unknown = await response.json().catch(() => null);
      throw this.errorFor(response, body);
    }
    const blob = await response.blob();
    const disposition = response.headers.get("content-disposition") ?? "";
    const match = /filename="?([^";]+)"?/.exec(disposition);
    return { blob, filename: match?.[1] ?? `phishscan-report-${reportId}.pdf` };
  }

  /**
   * A network-level failure (DNS, connection refused, CORS, offline — the
   * fetch promise itself rejecting) surfaces a raw, unfriendly browser
   * message like "Failed to fetch". Curate that into the same
   * `InvestigationServiceError` shape a bad HTTP response would produce, so
   * every caller sees one honest, readable "API unavailable" message
   * instead of an engine-specific string leaking into the UI.
   */
  private async request(input: string, init?: RequestInit): Promise<Response> {
    try {
      return await fetch(input, init);
    } catch {
      throw new InvestigationServiceError(
        "The investigation service could not be reached. Check your connection and try again.",
      );
    }
  }

  private errorFor(response: Response, body: unknown): InvestigationServiceError {
    const errorBody = body as ApiErrorBody | null;
    const message = errorBody?.error?.message ?? `The API request failed (${response.status}).`;
    return new InvestigationServiceError(message);
  }

  private async parseJson<T>(
    response: Response,
    schema: { safeParse: (input: unknown) => { success: boolean; data?: T; error?: unknown } },
    label: string,
  ): Promise<T> {
    const body: unknown = await response.json().catch(() => null);
    if (!response.ok) throw this.errorFor(response, body);

    const parsed = schema.safeParse(body);
    if (!parsed.success) {
      throw new InvestigationServiceError(
        `The ${label} API returned a response that doesn't match the expected contract.`,
        parsed.error,
      );
    }
    // Validated against the same schema the domain type is authored against;
    // safe to treat as the hand-authored type from here on.
    return parsed.data as T;
  }
}
