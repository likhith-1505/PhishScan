/**
 * Presentation-only "analysis in progress" stages shown while an
 * investigation is running.
 *
 * IMPORTANT: today's backend is mock data with a single fixed delay — there
 * are no real per-stage progress events. This list paces the loading UI by
 * elapsed time against `MOCK_INVESTIGATION_DURATION_MS`, which is the exact
 * duration `MockInvestigationService` waits before resolving (see
 * `services/mock-investigation-service.ts`), so the checklist never claims a
 * stage finished before the mock "backend" itself has gotten that far.
 *
 * When a real backend is connected, replace the elapsed-time pacing in
 * `InvestigationLoading` with actual progress events (e.g. SSE/WebSocket)
 * keyed by these same stage ids — do not keep faking progress against a
 * timer once real signals exist.
 */
export interface InvestigationProgressStage {
  id: string;
  label: string;
}

export const INVESTIGATION_PROGRESS_STAGES: readonly InvestigationProgressStage[] = [
  { id: "prepare", label: "Preparing investigation" },
  { id: "resolve_infrastructure", label: "Resolving infrastructure" },
  { id: "registration_evidence", label: "Collecting registration evidence" },
  { id: "certificates", label: "Analyzing certificates" },
  { id: "relationships", label: "Constructing relationships" },
  { id: "assessment", label: "Preparing assessment" },
] as const;

/**
 * Single source of truth for how long the mock investigation takes. Both
 * `MockInvestigationService` (the actual delay) and `InvestigationLoading`
 * (the simulated checklist pacing) import this constant so the two never
 * drift out of sync.
 */
export const MOCK_INVESTIGATION_DURATION_MS = 2600;
