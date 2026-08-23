import { HttpInvestigationService } from "./http-investigation-service";
import { InvestigationService } from "./investigation-service";
import { UnconfiguredInvestigationService } from "./unconfigured-investigation-service";

/**
 * Single wiring point for which `InvestigationService` implementation the app
 * uses. Everything else imports this constant and never instantiates a
 * concrete service directly.
 *
 * There are two states, and no path between them:
 *
 * 1. `NEXT_PUBLIC_API_BASE_URL` set  -> talk to that backend. Every failure
 *    surfaces as an error.
 * 2. unset                            -> `UnconfiguredInvestigationService`,
 *    which explains that no backend is configured and produces nothing.
 *
 * There is deliberately no third option. A client-side generator used to sit
 * here that fabricated an entire `InvestigationResult` — graph, findings,
 * certificate, scores — from a hash of the submitted URL, and an unset API URL
 * selected it silently. It has been deleted, not gated: a demo mode that can
 * render fabricated infrastructure through the real investigation UI is
 * indistinguishable from a working product to anyone looking at the screen.
 */
const apiBaseUrl = process.env.NEXT_PUBLIC_API_BASE_URL?.trim();

/** Whether no data source is configured. The app shows this state; it never fills it in. */
export const isUnconfigured = !apiBaseUrl;

export const investigationService: InvestigationService = apiBaseUrl
  ? new HttpInvestigationService(apiBaseUrl.replace(/\/+$/, ""))
  : new UnconfiguredInvestigationService();
