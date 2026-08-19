import {
  InvestigationComparison,
  InvestigationListItem,
  InvestigationResult,
  ReportSummary,
  SecurityReport,
} from "@/types/investigation";

/**
 * Abstraction boundary between UI code and however investigations are
 * actually produced. Components and hooks must depend only on this
 * interface, never on `MockInvestigationService` (or
 * `HttpInvestigationService`) directly.
 *
 * To connect a real backend later: implement this interface against your
 * API and swap the export in `investigation-service.instance.ts`. No UI
 * component should need to change.
 */
export interface InvestigationService {
  /** Submits a URL for investigation and resolves once analysis completes. */
  investigate(url: string): Promise<InvestigationResult>;
  /** Looks up a previously completed investigation by id, if still cached. */
  getInvestigation(id: string): Promise<InvestigationResult | null>;
  /** Investigation history, most recent first — the compact list shape, never the full graph/findings payload. */
  listInvestigations(): Promise<InvestigationListItem[]>;
  /**
   * Deterministically diffs the infrastructure graphs of two completed
   * investigations. Only valid for two investigations of the SAME target —
   * rejects with an `InvestigationServiceError` carrying the exact message
   * "Investigation comparison is only available for the same target."
   * otherwise, matching the backend's `TARGET_MISMATCH` error verbatim.
   */
  compareInvestigations(investigationId: string, otherId: string): Promise<InvestigationComparison>;
  /** Generates and persists a security assessment report for a completed investigation. */
  generateReport(investigationId: string): Promise<SecurityReport>;
  /** Looks up a previously generated report by id — what the report preview page renders. */
  getReport(reportId: string): Promise<SecurityReport | null>;
  /** Lists previously generated reports, most recent first — the Reports library. */
  listReports(): Promise<ReportSummary[]>;
  /**
   * Fetches the downloadable artifact for a report. A real backend returns
   * an actual PDF; the mock service returns a plain-text rendering, since
   * there is no client-side PDF renderer — see `lib/report-builder.ts`.
   */
  downloadReport(reportId: string): Promise<{ blob: Blob; filename: string }>;
}

export class InvestigationServiceError extends Error {
  constructor(message: string, public readonly cause?: unknown) {
    super(message);
    this.name = "InvestigationServiceError";
  }
}
