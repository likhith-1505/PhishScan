import { HttpInvestigationService } from "./http-investigation-service";
import { InvestigationService } from "./investigation-service";
import { MockInvestigationService } from "./mock-investigation-service";

/**
 * Single wiring point for which InvestigationService implementation the
 * app uses. Everything else (hooks, components, pages) imports this
 * constant and never instantiates a concrete service directly.
 *
 * Set `NEXT_PUBLIC_API_BASE_URL` to point the app at a running PhishScan
 * backend (see `backend/`); leave it unset to keep using the fully
 * client-side mock generator, which needs no backend at all. Either way,
 * every component sees the exact same `InvestigationService` interface.
 */
const apiBaseUrl = process.env.NEXT_PUBLIC_API_BASE_URL?.trim();

/** Whether the app is running on the client-side mock generator (no backend configured) — the one condition the demo investigation entry point (see `demo-investigation.ts`) is gated on, since it exists purely inside the mock service. */
export const isMockMode = !apiBaseUrl;

export const investigationService: InvestigationService = apiBaseUrl
  ? new HttpInvestigationService(apiBaseUrl.replace(/\/+$/, ""))
  : new MockInvestigationService();
