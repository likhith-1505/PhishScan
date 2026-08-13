import { GitCompare } from "lucide-react";
import { Card } from "@/components/ui/card";
import { SectionHeader } from "@/components/common/section-header";
import { Divider } from "@/components/common/divider";
import { cn } from "@/lib/utils";
import { GRAPH_CONTEXT_DISPLAY } from "@/lib/risk";
import { GraphContextStrength } from "@/types/investigation";

interface SignalComparisonProps {
  semanticScore: number;
  graphSignal: number;
  graphContextStrength: GraphContextStrength;
}

const SEGMENT_COUNT = 10;

function SignalSegments({ value }: { value: number }) {
  const filled = Math.round((Math.max(0, Math.min(100, value)) / 100) * SEGMENT_COUNT);
  return (
    <div className="mt-2 flex gap-1" aria-hidden>
      {Array.from({ length: SEGMENT_COUNT }, (_, i) => (
        <span key={i} className={cn("h-1.5 flex-1 rounded-[1px]", i < filled ? "bg-foreground/70" : "bg-muted")} />
      ))}
    </div>
  );
}

/**
 * A compact, at-a-glance comparison of the two independent model signals
 * plus how much infrastructure context backed the graph signal. These are
 * model signal strengths, not calibrated probabilities, and are not
 * directly equivalent to one another.
 */
export function SignalComparison({ semanticScore, graphSignal, graphContextStrength }: SignalComparisonProps) {
  const context = GRAPH_CONTEXT_DISPLAY[graphContextStrength];

  return (
    <Card className="p-6">
      <SectionHeader
        title="Signal comparison"
        description="Model signal strengths — not directly comparable probabilities."
        icon={<GitCompare className="size-4" aria-hidden />}
      />
      <div className="mt-5 grid grid-cols-1 divide-y divide-border sm:grid-cols-3 sm:divide-x sm:divide-y-0">
        <div className="pb-4 sm:px-6 sm:pb-0 first:sm:pl-0">
          <p className="font-mono text-2xl font-semibold tracking-tight tabular-nums text-foreground">
            {Math.round(semanticScore)}%
          </p>
          <p className="mt-1 text-xs font-medium tracking-wide text-muted-foreground uppercase">Semantic signal</p>
          <SignalSegments value={semanticScore} />
        </div>
        <div className="py-4 sm:px-6 sm:py-0">
          <p className="font-mono text-2xl font-semibold tracking-tight tabular-nums text-foreground">
            {Math.round(graphSignal)}%
          </p>
          <p className="mt-1 text-xs font-medium tracking-wide text-muted-foreground uppercase">
            Infrastructure signal
          </p>
          <SignalSegments value={graphSignal} />
        </div>
        <div className="pt-4 sm:px-6 sm:pt-0">
          <p className={cn("text-2xl font-semibold tracking-tight", context.textClassName)}>{context.label}</p>
          <p className="mt-1 text-xs font-medium tracking-wide text-muted-foreground uppercase">Graph context</p>
        </div>
      </div>
      <Divider className="my-4" />
      <p className="text-xs text-muted-foreground">
        Graph context indicates how much useful infrastructure information was available for this investigation.
        Limited context does not mean the domain is safe.
      </p>
    </Card>
  );
}
