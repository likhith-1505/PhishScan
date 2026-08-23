"use client";

import { isUnconfigured } from "@/services/investigation-service.instance";
import { cn } from "@/lib/utils";

/**
 * The shell's engine readout.
 *
 * Deliberately reports only what is knowable without asking anything: which
 * `InvestigationService` implementation this build is wired to. It never
 * probes the backend and never claims it is healthy — an "Operational" light
 * that is really just a hardcoded green dot would be exactly the kind of
 * fabricated status this product avoids. Live backend health stays where it
 * already is: Settings → About, behind an explicit "Check again".
 *
 * Two states, because there are genuinely two. There is no demo engine to
 * report any more: the client-side generator that fabricated whole
 * investigations was deleted rather than gated, so an unset API URL now
 * reports that nothing is configured instead of quietly inventing results.
 */
const STATES = {
  unconfigured: {
    label: "Not configured",
    dotClassName: "bg-amber-500",
    title:
      "No investigation backend is configured. Set NEXT_PUBLIC_API_BASE_URL to point at a PhishScan backend.",
  },
  backend: {
    label: "Backend configured",
    dotClassName: "bg-data",
    title: "Configured against a PhishScan backend. Live health is checked from Settings → About.",
  },
} as const;

export function SystemStatus({ className }: { className?: string }) {
  const state = isUnconfigured ? STATES.unconfigured : STATES.backend;

  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md border border-border bg-surface-2/50 px-2 py-1",
        className,
      )}
      title={state.title}
    >
      <span aria-hidden className={cn("size-1.5 rounded-full", state.dotClassName)} />
      <span className="text-metadata !tracking-[0.12em]">{state.label}</span>
    </span>
  );
}
