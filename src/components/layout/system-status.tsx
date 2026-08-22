"use client";

import { isMockMode } from "@/services/investigation-service.instance";
import { cn } from "@/lib/utils";

/**
 * The shell's engine readout.
 *
 * Deliberately reports only what is knowable without asking anything: which
 * `InvestigationService` implementation this build is wired to. It never
 * probes the backend and never claims it is healthy — an "Operational"
 * light that is really just a hardcoded green dot would be exactly the kind
 * of fabricated status this product avoids. Live backend health stays where
 * it already is: Settings → About, behind an explicit "Check again".
 *
 * Cyan is the product's live-data accent, so it marks a configured backend;
 * the mock engine reads as neutral.
 */
export function SystemStatus({ className }: { className?: string }) {
  const label = isMockMode ? "Mock engine" : "Backend configured";

  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md border border-border bg-surface-2/50 px-2 py-1",
        className,
      )}
      title={
        isMockMode
          ? "Running on the built-in client-side investigation engine — no backend required."
          : "Configured against a PhishScan backend. Live health is checked from Settings → About."
      }
    >
      <span
        aria-hidden
        className={cn(
          "size-1.5 rounded-full",
          isMockMode ? "bg-muted-foreground/60" : "bg-data",
        )}
      />
      <span className="text-metadata !tracking-[0.12em]">{label}</span>
    </span>
  );
}
