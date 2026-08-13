import { buildReportMarkdown } from "@/lib/report";
import { investigationResultSchema } from "@/types/schemas";
import { InvestigationResult, SecurityReport } from "@/types/investigation";
import { InvestigationService, InvestigationServiceError } from "./investigation-service";

interface ApiErrorBody {
  error?: { code?: string; message?: string };
}

/**
 * Talks to the real PhishScan investigation API (see `backend/`).
 *
 * Every response is validated through `investigationResultSchema` before
 * it reaches a component — the same contract the mock generator validates
 * itself against — so a backend contract drift fails loudly here instead
 * of silently rendering `undefined` somewhere in the UI.
 */
export class HttpInvestigationService implements InvestigationService {
  private cache = new Map<string, InvestigationResult>();

  constructor(private readonly baseUrl: string) {}

  async investigate(url: string): Promise<InvestigationResult> {
    const response = await fetch(`${this.baseUrl}/api/v1/investigations`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    const result = await this.parseResult(response);
    this.cache.set(result.id, result);
    return result;
  }

  async getInvestigation(id: string): Promise<InvestigationResult | null> {
    const response = await fetch(`${this.baseUrl}/api/v1/investigations/${encodeURIComponent(id)}`);
    if (response.status === 404) return null;
    const result = await this.parseResult(response);
    this.cache.set(result.id, result);
    return result;
  }

  async generateReport(investigationId: string): Promise<SecurityReport> {
    // The API doesn't have a report endpoint yet — reports are rendered
    // client-side from an already-fetched result, same as the mock service.
    const investigation = this.cache.get(investigationId) ?? (await this.getInvestigation(investigationId));
    if (!investigation) {
      throw new InvestigationServiceError(`No cached investigation found for id "${investigationId}"`);
    }
    return {
      id: `report_${investigationId}`,
      investigationId,
      generatedAt: new Date().toISOString(),
      title: `Security Assessment — ${investigation.domain}`,
      markdown: buildReportMarkdown(investigation),
    };
  }

  private async parseResult(response: Response): Promise<InvestigationResult> {
    const body: unknown = await response.json().catch(() => null);

    if (!response.ok) {
      const errorBody = body as ApiErrorBody | null;
      const message = errorBody?.error?.message ?? `The investigation API request failed (${response.status}).`;
      throw new InvestigationServiceError(message);
    }

    const parsed = investigationResultSchema.safeParse(body);
    if (!parsed.success) {
      throw new InvestigationServiceError(
        "The investigation API returned a response that doesn't match the expected contract.",
        parsed.error,
      );
    }
    // Validated against the same schema the domain type is authored against;
    // safe to treat as the hand-authored `InvestigationResult` from here on.
    return parsed.data as InvestigationResult;
  }
}
