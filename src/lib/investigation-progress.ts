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
  { id: "parse_url", label: "URL parsed" },
  { id: "resolve_domain", label: "Domain resolved" },
  { id: "enrich_infrastructure", label: "Infrastructure enriched" },
  { id: "analyze_evidence", label: "Analyzing evidence" },
  { id: "semantic_analysis", label: "Running semantic analysis" },
  { id: "infrastructure_context", label: "Evaluating infrastructure context" },
  { id: "final_assessment", label: "Computing final assessment" },
] as const;

/**
 * Single source of truth for how long the mock investigation takes. Both
 * `MockInvestigationService` (the actual delay) and `InvestigationLoading`
 * (the simulated checklist pacing) import this constant so the two never
 * drift out of sync.
 */
export const MOCK_INVESTIGATION_DURATION_MS = 2600;
