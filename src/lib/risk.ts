import { CircleHelp, Shield, ShieldAlert, ShieldQuestionMark, type LucideIcon } from "lucide-react";
import { Classification, GraphContextStrength, RiskCategory, Severity, SignalSeverity } from "@/types/investigation";

/**
 * Single source of truth for how risk levels are labeled, colored, and
 * iconified. Never hard-code verdict copy or colors in components — import
 * this config instead so severity treatment stays consistent everywhere.
 */

export interface SeverityDisplay {
  label: string;
  shortLabel: string;
  description: string;
  /** Tailwind classes for a solid badge (text + background + border). */
  badgeClassName: string;
  /** Tailwind text-color class, for use in charts/metrics. */
  textClassName: string;
  /** Tailwind class for a small solid dot indicator. */
  dotClassName: string;
  /** Tailwind class for a meter/progress-bar fill. */
  fillClassName: string;
}

/**
 * The same severity ramp as a raw colour, for surfaces that cannot take a
 * Tailwind class — SVG strokes, gradients, graph edges, the radial risk
 * gauge. Keyed by `RiskCategory` so there is still exactly one mapping from
 * severity to colour in the product.
 */
export const RISK_CATEGORY_COLOR: Record<RiskCategory, string> = {
  // Neutral, deliberately not the low-risk green: an unassessed target must
  // never be *coloured* as a safe one, since colour is read before text.
  [RiskCategory.Unassessed]: "oklch(0.62 0.01 260)",
  [RiskCategory.Low]: "oklch(0.68 0.13 165)",
  [RiskCategory.Guarded]: "oklch(0.7 0.12 200)",
  [RiskCategory.Suspicious]: "oklch(0.74 0.16 75)",
  [RiskCategory.HighRisk]: "oklch(0.68 0.19 42)",
  [RiskCategory.Critical]: "oklch(0.64 0.23 22)",
};

/**
 * Risk category display config, keyed by score bucket. Ordered least to
 * most severe. These are UI categories only, not scientifically validated
 * thresholds.
 */
export const RISK_CATEGORY_DISPLAY: Record<RiskCategory, SeverityDisplay> = {
  [RiskCategory.Unassessed]: {
    label: "Not assessed",
    shortLabel: "NOT ASSESSED",
    description: "No infrastructure evidence was collected, so no assessment could be made.",
    badgeClassName:
      "bg-stone-100 text-stone-700 border-stone-300 dark:bg-stone-900/50 dark:text-stone-300 dark:border-stone-700",
    textClassName: "text-stone-600 dark:text-stone-300",
    dotClassName: "bg-stone-400",
    fillClassName: "bg-stone-400",
  },
  [RiskCategory.Low]: {
    label: "Low",
    shortLabel: "LOW",
    description: "The current heuristics found no adverse signal — an absence of signal, not a verified all-clear.",
    badgeClassName:
      "bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-950/40 dark:text-emerald-400 dark:border-emerald-900",
    textClassName: "text-emerald-600 dark:text-emerald-400",
    dotClassName: "bg-emerald-500",
    fillClassName: "bg-emerald-500",
  },
  [RiskCategory.Guarded]: {
    label: "Guarded",
    shortLabel: "GUARDED",
    description: "Minor signals were observed, none individually conclusive.",
    badgeClassName:
      "bg-sky-50 text-sky-700 border-sky-200 dark:bg-sky-950/40 dark:text-sky-400 dark:border-sky-900",
    textClassName: "text-sky-600 dark:text-sky-400",
    dotClassName: "bg-sky-500",
    fillClassName: "bg-sky-500",
  },
  [RiskCategory.Suspicious]: {
    label: "Suspicious",
    shortLabel: "SUSPICIOUS",
    description: "Some signals warrant caution before trusting this URL.",
    badgeClassName:
      "bg-amber-50 text-amber-800 border-amber-200 dark:bg-amber-950/40 dark:text-amber-400 dark:border-amber-900",
    textClassName: "text-amber-600 dark:text-amber-400",
    dotClassName: "bg-amber-500",
    fillClassName: "bg-amber-500",
  },
  [RiskCategory.HighRisk]: {
    label: "High Risk",
    shortLabel: "HIGH RISK",
    description: "Multiple corroborating signals indicate likely malicious intent.",
    badgeClassName:
      "bg-orange-50 text-orange-800 border-orange-200 dark:bg-orange-950/40 dark:text-orange-400 dark:border-orange-900",
    textClassName: "text-orange-600 dark:text-orange-400",
    dotClassName: "bg-orange-500",
    fillClassName: "bg-orange-500",
  },
  [RiskCategory.Critical]: {
    label: "Critical",
    shortLabel: "CRITICAL",
    description: "Strong, high-confidence evidence of active phishing infrastructure.",
    badgeClassName:
      "bg-red-50 text-red-800 border-red-200 dark:bg-red-950/40 dark:text-red-400 dark:border-red-900",
    textClassName: "text-red-600 dark:text-red-400",
    dotClassName: "bg-red-500",
    fillClassName: "bg-red-500",
  },
};

/** UI risk scale. Categories only — not a scientifically validated threshold table. */
export function riskCategoryFromScore(score: number): RiskCategory {
  if (score >= 80) return RiskCategory.Critical;
  if (score >= 60) return RiskCategory.HighRisk;
  if (score >= 40) return RiskCategory.Suspicious;
  if (score >= 20) return RiskCategory.Guarded;
  return RiskCategory.Low;
}

/**
 * Classification display config. Classification is "what we believe this
 * is" (a coarse, human-facing label), distinct from the numeric risk
 * category — see the `Classification` doc comment in the domain model.
 */
export interface ClassificationDisplay {
  label: string;
  icon: LucideIcon;
  textClassName: string;
}

export const CLASSIFICATION_DISPLAY: Record<Classification, ClassificationDisplay> = {
  [Classification.InsufficientEvidence]: {
    label: "Not assessed",
    // A question mark, not a shield: no protective claim is being made either
    // way. Every other icon here asserts a verdict.
    icon: CircleHelp,
    textClassName: "text-stone-600 dark:text-stone-300",
  },
  [Classification.Legitimate]: {
    // "No adverse signal", not "Legitimate": the heuristics reaching a low
    // score means their fixed rules did not match, not that the site was
    // verified legitimate. A plain shield, not `ShieldCheck` — a checkmark
    // asserts "verified", which the pipeline never establishes. See
    // `backend/README.md`'s "Credibility audit: the LOW verdict is not a
    // safety claim".
    label: "No adverse signal",
    icon: Shield,
    textClassName: "text-emerald-600 dark:text-emerald-400",
  },
  [Classification.Suspicious]: {
    label: "Suspicious",
    icon: ShieldQuestionMark,
    textClassName: "text-amber-600 dark:text-amber-400",
  },
  [Classification.Phishing]: {
    label: "Phishing",
    icon: ShieldAlert,
    textClassName: "text-red-600 dark:text-red-400",
  },
};

/** Coarser display config for individual evidence signals/reasons. */
export const SIGNAL_SEVERITY_DISPLAY: Record<SignalSeverity, SeverityDisplay> = {
  [SignalSeverity.Info]: {
    label: "Info",
    shortLabel: "INFO",
    description: "Informational only.",
    textClassName: "text-muted-foreground",
    dotClassName: "bg-slate-400",
    fillClassName: "bg-slate-400",
    badgeClassName:
      "bg-slate-50 text-slate-700 border-slate-200 dark:bg-slate-900/40 dark:text-slate-400 dark:border-slate-800",
  },
  [SignalSeverity.Low]: RISK_CATEGORY_DISPLAY[RiskCategory.Low],
  [SignalSeverity.Suspicious]: RISK_CATEGORY_DISPLAY[RiskCategory.Suspicious],
  [SignalSeverity.HighRisk]: RISK_CATEGORY_DISPLAY[RiskCategory.HighRisk],
  [SignalSeverity.Critical]: RISK_CATEGORY_DISPLAY[RiskCategory.Critical],
};

/**
 * Display config for Finding severity. Intentionally its own labels
 * ("Medium" has no equivalent in `SignalSeverity`) even though the color
 * treatment borrows from the analogous risk category for visual consistency.
 */
export const FINDING_SEVERITY_DISPLAY: Record<Severity, SeverityDisplay> = {
  [Severity.Low]: { ...RISK_CATEGORY_DISPLAY[RiskCategory.Low], label: "Low", shortLabel: "LOW" },
  [Severity.Medium]: {
    ...RISK_CATEGORY_DISPLAY[RiskCategory.Suspicious],
    label: "Medium",
    shortLabel: "MEDIUM",
  },
  [Severity.High]: { ...RISK_CATEGORY_DISPLAY[RiskCategory.HighRisk], label: "High", shortLabel: "HIGH" },
  [Severity.Critical]: {
    ...RISK_CATEGORY_DISPLAY[RiskCategory.Critical],
    label: "Critical",
    shortLabel: "CRITICAL",
  },
};

export interface GraphContextDisplay {
  label: string;
  textClassName: string;
}

/** Graph context strength is about data availability, never about safety. */
export const GRAPH_CONTEXT_DISPLAY: Record<GraphContextStrength, GraphContextDisplay> = {
  [GraphContextStrength.Limited]: { label: "Limited", textClassName: "text-amber-600 dark:text-amber-400" },
  [GraphContextStrength.Moderate]: { label: "Moderate", textClassName: "text-sky-600 dark:text-sky-400" },
  [GraphContextStrength.Rich]: { label: "Rich", textClassName: "text-emerald-600 dark:text-emerald-400" },
};

/**
 * Shared available/unavailable display for a provider or enrichment
 * source — the one place this pairing is defined, reused by the Overview
 * teaser, the Assessment tab's provider grid, and the Diagnostics panel
 * (previously three separate hardcoded copies of the same emerald/red
 * dot+text treatment).
 */
export const PROVIDER_STATE_DISPLAY: Record<
  "available" | "empty" | "unavailable" | "simulated",
  { label: string; textClassName: string; dotClassName: string }
> = {
  available: {
    label: "Available",
    textClassName: "text-emerald-600 dark:text-emerald-400",
    dotClassName: "bg-emerald-500",
  },
  // Deliberately neutral, not red: the provider worked and the honest answer
  // about this domain is "nothing on record". Colouring it as a failure would
  // make a normal state look like an outage.
  empty: {
    label: "No records",
    textClassName: "text-muted-foreground",
    dotClassName: "bg-muted-foreground/50",
  },
  unavailable: {
    label: "Unavailable",
    textClassName: "text-red-600 dark:text-red-400",
    dotClassName: "bg-red-500",
  },
  simulated: {
    label: "Simulated",
    textClassName: "text-amber-600 dark:text-amber-400",
    dotClassName: "bg-amber-500",
  },
};
