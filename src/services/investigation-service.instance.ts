import { HttpInvestigationService } from "./http-investigation-service";
import { InvestigationService } from "./investigation-service";
import { MockInvestigationService } from "./mock-investigation-service";
import { UnconfiguredInvestigationService } from "./unconfigured-investigation-service";

/**
 * Single wiring point for which `InvestigationService` implementation the app
 * uses. Everything else (hooks, components, pages) imports this constant and
 * never instantiates a concrete service directly.
 *
 * There are three states, and — importantly — no implicit path between them:
 *
 * 1. `NEXT_PUBLIC_API_BASE_URL` set → talk to that backend. Every failure is
 *    surfaced as an error; there is no fallback to fabricated data.
 * 2. `NEXT_PUBLIC_DEMO_MODE=true` → the fully client-side generator, for
 *    demos and for developing UI with no backend running.
 * 3. Neither → `UnconfiguredInvestigationService`, which explains that no
 *    backend is configured and produces nothing.
 *
 * State 3 used to be state 2: an unset API URL silently selected the mock
 * generator, so a deployment that had simply lost its backend configuration
 * carried on serving confident, fabricated investigations with no indication
 * that anything was wrong. Demo data is now something you ask for, never
 * something you fall into.
 *
 * Demo mode is ignored when an API base URL is present, so a stray build-time
 * flag cannot quietly replace a configured backend.
 */
const apiBaseUrl = process.env.NEXT_PUBLIC_API_BASE_URL?.trim();
const demoModeRequested = process.env.NEXT_PUBLIC_DEMO_MODE?.trim().toLowerCase() === "true";

/** Whether the app is running on the client-side generator. Requires an explicit opt-in. */
export const isMockMode = !apiBaseUrl && demoModeRequested;

/** Whether no data source is configured at all — neither a backend nor demo mode. */
export const isUnconfigured = !apiBaseUrl && !demoModeRequested;

export const investigationService: InvestigationService = apiBaseUrl
  ? new HttpInvestigationService(apiBaseUrl.replace(/\/+$/, ""))
  : demoModeRequested
    ? new MockInvestigationService()
    : new UnconfiguredInvestigationService();
