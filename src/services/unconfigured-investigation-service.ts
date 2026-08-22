import { InvestigationService, InvestigationServiceError } from "./investigation-service";
import type {
  InvestigationComparison,
  InvestigationListItem,
  InvestigationResult,
  ReportSummary,
  SecurityReport,
} from "@/types/investigation";

const MESSAGE =
  "No investigation backend is configured. Set NEXT_PUBLIC_API_BASE_URL to point at a PhishScan " +
  "backend, or set NEXT_PUBLIC_DEMO_MODE=true to explore the interface with simulated data.";

/**
 * The service used when the app has no data source at all.
 *
 * Every method fails with the same explanation rather than returning
 * anything. That is the entire point: the alternative — quietly selecting the
 * client-side generator, which is what an unset API URL used to do — meant a
 * misconfigured deployment produced fabricated investigations that looked
 * exactly like real ones. An error a user can act on is strictly better than
 * a confident answer that is not true.
 */
export class UnconfiguredInvestigationService implements InvestigationService {
  async investigate(): Promise<InvestigationResult> {
    throw new InvestigationServiceError(MESSAGE);
  }

  async getInvestigation(): Promise<InvestigationResult | null> {
    throw new InvestigationServiceError(MESSAGE);
  }

  async listInvestigations(): Promise<InvestigationListItem[]> {
    throw new InvestigationServiceError(MESSAGE);
  }

  async compareInvestigations(): Promise<InvestigationComparison> {
    throw new InvestigationServiceError(MESSAGE);
  }

  async generateReport(): Promise<SecurityReport> {
    throw new InvestigationServiceError(MESSAGE);
  }

  async getReport(): Promise<SecurityReport | null> {
    throw new InvestigationServiceError(MESSAGE);
  }

  async listReports(): Promise<ReportSummary[]> {
    throw new InvestigationServiceError(MESSAGE);
  }

  async downloadReport(): Promise<{ blob: Blob; filename: string }> {
    throw new InvestigationServiceError(MESSAGE);
  }
}
