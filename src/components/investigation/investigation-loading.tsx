"use client";

import { useEffect, useState } from "react";
import { motion, useReducedMotion } from "framer-motion";
import { cn } from "@/lib/utils";

interface InvestigationLoadingProps {
  domain?: string;
}

/**
 * The in-progress analysis console.
 *
 * IMPORTANT — what this deliberately does not do: it never claims a
 * particular stage has *completed*. This component cannot know which
 * `InvestigationService` is running (nor should it — see
 * `services/investigation-service.ts`'s abstraction boundary), and a real
 * backend's DNS/RDAP/CT/ASN calls each take anywhere from tens of
 * milliseconds to several seconds. A checklist ticking itself off against a
 * timer would be fabricated technical progress.
 *
 * So the stage list is presented as the pipeline's *shape* — the work an
 * investigation genuinely performs, in order — under a sweeping scan line,
 * with an indeterminate activity bar. There are no checkmarks, no
 * percentages, and no per-stage "done" state. The elapsed counter is the
 * one quantitative claim made, and it is real: how long the request has
 * actually been in flight.
 */
const PIPELINE_STAGES = [
  "Normalizing target URL",
  "Resolving DNS records",
  "Reading registration data",
  "Searching certificate transparency",
  "Mapping hosting network",
  "Building infrastructure graph",
  "Correlating findings",
] as const;

export function InvestigationLoading({ domain }: InvestigationLoadingProps) {
  const [elapsedSeconds, setElapsedSeconds] = useState(0);
  const reduceMotion = useReducedMotion();

  useEffect(() => {
    const interval = setInterval(() => setElapsedSeconds((s) => s + 1), 1000);
    return () => clearInterval(interval);
  }, []);

  return (
    <div
      role="status"
      aria-live="polite"
      aria-busy="true"
      className="surface-lit elevation-2 relative overflow-hidden rounded-xl border border-border bg-surface-1"
    >
      {/* Indeterminate activity bar — a real "working" signal with no
          implied completion percentage. */}
      <div className="absolute inset-x-0 top-0 h-px overflow-hidden bg-border">
        {!reduceMotion ? (
          <motion.div
            className="h-full w-1/3 bg-brand"
            animate={{ x: ["-100%", "300%"] }}
            transition={{ duration: 1.4, repeat: Infinity, ease: "easeInOut" }}
          />
        ) : (
          <div className="h-full w-full bg-brand/40" />
        )}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-border px-5 py-4">
        <div className="flex min-w-0 items-center gap-2.5">
          <span aria-hidden className="pulse-dot size-1.5 shrink-0 rounded-full bg-brand" />
          <p className="text-metadata !tracking-[0.18em] !text-brand">Investigation running</p>
        </div>
        <span className="text-technical text-xs text-muted-foreground tabular-nums">{elapsedSeconds}s elapsed</span>
      </div>

      <div className="px-5 py-5">
        <p className="text-technical text-sm break-all sm:text-base">{domain ?? "target"}</p>

        <div className="relative mt-5">
          {/* The sweep is decorative motion across the pipeline list — it is
              not positioned by, and does not represent, real stage state. */}
          {!reduceMotion ? (
            <motion.div
              aria-hidden
              className="pointer-events-none absolute inset-x-0 h-16 rounded-lg"
              style={{
                background:
                  "linear-gradient(to bottom, transparent, var(--brand-muted), transparent)",
              }}
              animate={{ y: ["-4rem", "100%"] }}
              transition={{ duration: 2.2, repeat: Infinity, ease: "linear" }}
            />
          ) : null}

          <ul className="relative grid gap-y-2 sm:grid-cols-2 sm:gap-x-8">
            {PIPELINE_STAGES.map((stage) => (
              <li key={stage} className="flex items-center gap-2.5">
                <span aria-hidden className="size-1 shrink-0 rounded-full bg-muted-foreground/50" />
                <span className={cn("text-[13px] text-muted-foreground")}>{stage}</span>
              </li>
            ))}
          </ul>
        </div>

        <p className="mt-5 text-xs leading-relaxed text-muted-foreground">
          These are the stages this investigation runs. Individual providers return at their own pace, so no
          per-stage completion is shown — only the real elapsed time above.
        </p>
      </div>
    </div>
  );
}
