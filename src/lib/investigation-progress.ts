/**
 * How long `MockInvestigationService` artificially delays before resolving,
 * to feel like real network-bound work rather than an instant response.
 * `InvestigationLoading` no longer paces a stage-by-stage checklist against
 * this (see that component's doc comment) — it's now only the mock
 * service's own delay, not something the UI reads.
 */
export const MOCK_INVESTIGATION_DURATION_MS = 2600;
