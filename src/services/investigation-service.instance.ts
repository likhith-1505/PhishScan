import { InvestigationService } from "./investigation-service";
import { MockInvestigationService } from "./mock-investigation-service";

/**
 * Single wiring point for which InvestigationService implementation the
 * app uses. Everything else (hooks, components, pages) imports this
 * constant and never instantiates a concrete service directly.
 *
 * To connect the real backend: create e.g. `HttpInvestigationService`
 * implementing `InvestigationService` and swap the line below. No other
 * file needs to change.
 */
export const investigationService: InvestigationService = new MockInvestigationService();
