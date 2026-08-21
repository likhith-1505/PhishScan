"use client";

import { useEffect, useState } from "react";
import { Card } from "@/components/ui/card";
import { InlineSpinner } from "@/components/common/loading-state";

interface InvestigationLoadingProps {
  domain?: string;
}

/**
 * The in-progress analysis state — a neutral "investigating" indicator, not
 * a fabricated per-stage checklist.
 *
 * This used to pace a "Resolving infrastructure / Collecting registration
 * evidence / Analyzing certificates / ..." checklist against a fixed timer
 * (`MOCK_INVESTIGATION_DURATION_MS`). That was only ever honest for
 * `MockInvestigationService`'s own fixed delay — this component has no way
 * to know which `InvestigationService` is actually running (nor should it;
 * see `services/investigation-service.ts`'s abstraction boundary), and a
 * real backend's DNS/RDAP/CT/ASN calls can each take anywhere from tens of
 * milliseconds to several seconds. Claiming "Analyzing certificates ✓ done"
 * on a timer that has nothing to do with whether that provider call has
 * actually returned is exactly the fake technical progress this product
 * commits to never showing. The elapsed-seconds counter below is the one
 * thing this state can say honestly: how long the request has actually been
 * in flight, nothing more specific.
 */
export function InvestigationLoading({ domain }: InvestigationLoadingProps) {
  const [elapsedSeconds, setElapsedSeconds] = useState(0);

  useEffect(() => {
    const interval = setInterval(() => setElapsedSeconds((s) => s + 1), 1000);
    return () => clearInterval(interval);
  }, []);

  return (
    <Card className="p-6" role="status" aria-live="polite">
      <div className="flex items-center gap-3">
        <InlineSpinner className="text-brand" />
        <p className="text-sm font-medium text-foreground">
          Investigating {domain ? <span className="text-technical">{domain}</span> : "target"}
        </p>
        <span className="text-technical ml-auto text-xs text-muted-foreground tabular-nums">{elapsedSeconds}s</span>
      </div>
      <p className="mt-3 text-xs text-muted-foreground">
        Resolving DNS, registration, certificate, and network data for this target. This can take a few seconds.
      </p>
    </Card>
  );
}
