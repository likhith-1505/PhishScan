import { InvestigationResult, SecurityReport } from "@/types/investigation";

/**
 * Abstraction boundary between UI code and however investigations are
 * actually produced. Components and hooks must depend only on this
 * interface, never on `MockInvestigationService` (or a future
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
  /** Generates a professional security assessment report for a completed investigation. */
  generateReport(investigationId: string): Promise<SecurityReport>;
}

export class InvestigationServiceError extends Error {
  constructor(message: string, public readonly cause?: unknown) {
    super(message);
    this.name = "InvestigationServiceError";
  }
}
