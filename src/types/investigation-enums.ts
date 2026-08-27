/**
 * Every *runtime* value in the investigation domain model — the enums and
 * the one ordering constant derived from them.
 *
 * Deliberately separate from `investigation.ts`, which is otherwise ~500
 * lines of pure type declarations that erase at build time. Mixing the two
 * created a real ordering hazard: `types/schemas.ts` calls `z.enum(...)` at
 * *module-evaluation* time, and the two enums it needed
 * (`InvestigationTrackingStatus`, `ModelStatus`) sat near the bottom of
 * that file, behind ~270 lines of type-only declarations. Any partial or
 * out-of-order evaluation of that module (a Turbopack HMR update after it
 * is edited; a future import cycle) left those late bindings `undefined`,
 * and `z.enum(undefined)` throws `Cannot convert undefined or null to
 * object` — an opaque TypeError naming neither the schema nor the enum,
 * surfacing at the import site rather than the cause.
 *
 * Keeping the values in a module that contains *only* values removes that
 * hazard: there is nothing here that can be evaluated partially. Every enum
 * is re-exported from `investigation.ts`, so existing
 * `from "@/types/investigation"` imports are unaffected.
 */

/**
 * The overall risk category derived from a URL's risk score, ordered from
 * least to most severe. This is a UI presentation bucket, not a claim of a
 * scientifically validated threshold.
 */
export enum RiskCategory {
  Low = "low",
  Guarded = "guarded",
  Suspicious = "suspicious",
  HighRisk = "high_risk",
  Critical = "critical",
  /**
   * Not a point on the scale above. Every other member answers "how severe is
   * this"; this one says the question was never answerable, because no
   * infrastructure evidence was collected to answer it with. It is excluded
   * from `SEVERITY_ORDER` deliberately — an unassessed target does not sit
   * above or below a low-risk one.
   */
  Unassessed = "unassessed",
}

/**
 * The model's high-level classification of the URL. This is distinct from
 * `RiskCategory`: classification is "what we believe this is", while risk
 * category is "how severe the score is". The two are correlated but not
 * interchangeable — a `Suspicious` classification can still land in a
 * `HighRisk` score bucket, for example.
 */
export enum Classification {
  Legitimate = "legitimate",
  Suspicious = "suspicious",
  Phishing = "phishing",
  /**
   * No infrastructure evidence was collected, so no assessment was made.
   * Deliberately not a fourth point between legitimate and phishing — it is
   * the absence of a verdict rather than a weak one, and it can only ever
   * replace `Legitimate`. An adverse verdict rests on the URL's own lexical
   * properties, which are available whether or not any provider answered.
   */
  InsufficientEvidence = "insufficient_evidence",
}

/**
 * Severity used for individual signals/reasons, which is a superset of
 * RiskCategory (a single signal can also be purely informational).
 */
export enum SignalSeverity {
  Info = "info",
  Low = "low",
  Suspicious = "suspicious",
  HighRisk = "high_risk",
  Critical = "critical",
}

/**
 * Severity used for structured Findings. Deliberately a distinct vocabulary
 * from `SignalSeverity` (findings use "Medium", not "Suspicious") — findings
 * are a curated, human-facing summary rather than a raw signal feed.
 */
export enum Severity {
  Low = "low",
  Medium = "medium",
  High = "high",
  Critical = "critical",
}

/** Authoritative severity ordering for findings, least to most severe. */
export const SEVERITY_ORDER: readonly Severity[] = [
  Severity.Low,
  Severity.Medium,
  Severity.High,
  Severity.Critical,
] as const;

/**
 * How much usable infrastructure information (DNS, certificates, hosting
 * history, related domains, ...) was actually available for this
 * investigation. Limited context is a statement about data availability,
 * not a statement about safety.
 */
export enum GraphContextStrength {
  Limited = "limited",
  Moderate = "moderate",
  Rich = "rich",
}

/**
 * Whether the infrastructure graph had anything to assess — separate from how
 * much context there was (`GraphContextStrength`) and from what assessing it
 * found (`graphSignal`). Not a confidence and not a percentage.
 */
export enum GraphEvaluationState {
  /** Observed infrastructure existed beyond the target, so `graphSignal` is a real finding — 0 included. */
  Evaluated = "evaluated",
  /** Only the submitted target was in the graph: `graphSignal` is 0 because nothing was assessed. */
  NoObservedInfrastructure = "no_observed_infrastructure",
}

export enum InvestigationStatus {
  Idle = "idle",
  Pending = "pending",
  InProgress = "in_progress",
  Completed = "completed",
  Failed = "failed",
}

export enum SignalCategory {
  UrlSemantics = "url_semantics",
  Infrastructure = "infrastructure",
  Certificate = "certificate",
  Dns = "dns",
  Reputation = "reputation",
}

/**
 * The job-tracking status of an `Investigation` record — distinct from
 * `InvestigationStatus` above, which is the terminal `status` field
 * embedded in a completed *result*. Mirrors the backend's
 * `domain.investigation.enums.InvestigationStatus` (the tracking-record
 * enum, not the result one) verbatim.
 */
export enum InvestigationTrackingStatus {
  Queued = "queued",
  Running = "running",
  Completed = "completed",
  Failed = "failed",
}

/**
 * Whether an investigation's infrastructure evidence was really observed.
 *
 * The authoritative answer to that question, and the only one — the backend
 * derives it from the identity of the provider that actually returned each
 * result, never from configuration. A fabricated IP must never be presented as
 * a resolved one.
 *
 * Distinct from `ModelStatus`, which is about the *detectors*. Neither the
 * backend's production data path nor this frontend has any simulated provider
 * wired into it — the frontend's built-in demo engine was deleted rather than
 * gated, and the backend's simulators live under `tests/`. `Simulated` remains
 * in the vocabulary because the field has to be able to say so if that ever
 * stops being true.
 */
export enum EnrichmentProvenance {
  /** Every provider that returned data was a real one. */
  Observed = "observed",
  /** At least one provider that returned data fabricated it. */
  Simulated = "simulated",
  /** Nothing returned, or the record predates this field. */
  Unknown = "unknown",
}

/**
 * Whether an assessment came from a validated production model. Today this is
 * always `Experimental`: detection is heuristic and no trained fused detector
 * has been validated and deployed.
 *
 * Carried by both `InvestigationResult.modelStatus` and a report's assessment.
 * A statement about the *detector* — what the evidence is worth is
 * `EnrichmentProvenance`, and the two are deliberately not the same field.
 */
export enum ModelStatus {
  Experimental = "experimental",
  Production = "production",
}
