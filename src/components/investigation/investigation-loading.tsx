"use client";

import { useEffect, useState } from "react";
import { motion } from "framer-motion";
import { Check, Circle } from "lucide-react";
import { Card } from "@/components/ui/card";
import { INVESTIGATION_PROGRESS_STAGES, MOCK_INVESTIGATION_DURATION_MS } from "@/lib/investigation-progress";
import { cn } from "@/lib/utils";

interface InvestigationLoadingProps {
  domain?: string;
}

/**
 * The in-progress analysis state.
 *
 * The checklist below is a *visual simulation*, not a feed of real backend
 * events — today's investigation is a single mock delay with no per-stage
 * telemetry. Its pacing is driven by `MOCK_INVESTIGATION_DURATION_MS`, the
 * exact duration the mock service waits, so it never claims a stage is done
 * before the mock "backend" has actually gotten that far. See
 * lib/investigation-progress.ts for the honesty constraint this is built
 * around, and replace the timer with real progress events once a backend
 * that emits them exists.
 */
export function InvestigationLoading({ domain }: InvestigationLoadingProps) {
  const [activeIndex, setActiveIndex] = useState(0);

  useEffect(() => {
    const stepMs = MOCK_INVESTIGATION_DURATION_MS / INVESTIGATION_PROGRESS_STAGES.length;
    const interval = setInterval(() => {
      setActiveIndex((current) => Math.min(current + 1, INVESTIGATION_PROGRESS_STAGES.length - 1));
    }, stepMs);
    return () => clearInterval(interval);
  }, []);

  return (
    <Card className="p-6" role="status" aria-live="polite">
      <div className="flex items-center justify-between gap-4">
        <p className="text-sm font-medium text-foreground">
          Investigating {domain ? <span className="text-technical">{domain}</span> : "domain"}
        </p>
        <span className="text-metadata tabular-nums">
          {Math.min(activeIndex + 1, INVESTIGATION_PROGRESS_STAGES.length)}/{INVESTIGATION_PROGRESS_STAGES.length}
        </span>
      </div>

      <div className="mt-3 flex gap-1" aria-hidden>
        {INVESTIGATION_PROGRESS_STAGES.map((stage, index) => (
          <span
            key={stage.id}
            className={cn(
              "h-1 flex-1 rounded-[1px] transition-colors duration-300",
              index <= activeIndex ? "bg-brand" : "bg-muted",
            )}
          />
        ))}
      </div>

      <ul className="mt-5 space-y-2.5">
        {INVESTIGATION_PROGRESS_STAGES.map((stage, index) => {
          const state = index < activeIndex ? "done" : index === activeIndex ? "active" : "pending";
          return (
            <motion.li
              key={stage.id}
              initial={false}
              animate={{ opacity: state === "pending" ? 0.5 : 1 }}
              transition={{ duration: 0.25 }}
              className="flex items-center gap-2.5 text-sm"
            >
              {state === "done" ? (
                <Check className="size-4 shrink-0 text-emerald-600 dark:text-emerald-400" aria-hidden />
              ) : state === "active" ? (
                <span className="relative flex size-4 shrink-0 items-center justify-center" aria-hidden>
                  <span className="absolute size-3.5 rounded-full bg-foreground/10" />
                  <span className="size-2 animate-pulse rounded-full bg-foreground" />
                </span>
              ) : (
                <Circle className="size-4 shrink-0 text-muted-foreground/40" aria-hidden />
              )}
              <span className={cn(state === "pending" ? "text-muted-foreground" : "text-foreground")}>
                {stage.label}
              </span>
            </motion.li>
          );
        })}
      </ul>

      <p className="mt-5 text-xs text-muted-foreground">
        Analyzing URL semantics and infrastructure relationships. This can take a few seconds.
      </p>
    </Card>
  );
}
