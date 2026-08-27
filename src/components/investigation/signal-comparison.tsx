import { GitCompare } from "lucide-react";
import { Card } from "@/components/ui/card";
import { SectionHeader } from "@/components/common/section-header";
import { Divider } from "@/components/common/divider";
import { ModelStatusBadge } from "@/components/investigation/model-status-badge";
import { formatPercent } from "@/lib/format";
import { cn } from "@/lib/utils";
import { GRAPH_CONTEXT_DISPLAY } from "@/lib/risk";
import { GraphContextStrength, GraphEvaluationState, InfrastructureGraph } from "@/types/investigation";
import { ModelStatus } from "@/types/investigation-enums";

interface ModelEvidenceProps {
  semanticScore: number;
  graphSignal: number;
  graphEvaluationState: GraphEvaluationState;
  graphContextStrength: GraphContextStrength;
  graph: InfrastructureGraph;
  relatedDomainCount: number;
  modelStatus: ModelStatus;
}

const SEGMENT_COUNT = 10;

const DENSITY_LABEL: Record<GraphContextStrength, string> = {
  [GraphContextStrength.Limited]: "Low neighbourhood density",
  [GraphContextStrength.Moderate]: "Moderate neighbourhood density",
  [GraphContextStrength.Rich]: "High neighbourhood density",
};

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
 * The independent heuristic signals behind the verdict — semantic,
 * infrastructure, and how much graph context actually backed the
 * infrastructure read. These are rule-based signal strengths, not calibrated
 * probabilities, and are not directly equivalent to one another. Limited
 * graph context is a statement about data availability, not a safety
 * signal — the copy here says so explicitly rather than letting a reader
 * infer it.
 */
export function ModelEvidence({
  semanticScore,
  graphSignal,
  graphEvaluationState,
  graphContextStrength,
  graph,
  relatedDomainCount,
  modelStatus,
}: ModelEvidenceProps) {
  const context = GRAPH_CONTEXT_DISPLAY[graphContextStrength];
  const relationshipCount = graph.edges.length;
  // "0%" would read as "the infrastructure was assessed and scored zero". When
  // nothing was observed there was no assessment at all, and the two must not
  // render identically — see `GraphEvaluationState`.
  const graphEvaluated = graphEvaluationState === GraphEvaluationState.Evaluated;

  return (
    <Card className="p-6">
      <SectionHeader
        title="Signal strengths"
        description="Independent heuristic signals behind the verdict — not directly comparable probabilities."
        icon={<GitCompare className="size-4" aria-hidden />}
        action={<ModelStatusBadge modelStatus={modelStatus} />}
      />
      <div className="mt-5 grid grid-cols-1 divide-y divide-border sm:grid-cols-3 sm:divide-x sm:divide-y-0">
        <div className="pb-4 sm:px-6 sm:pb-0 first:sm:pl-0">
          <p className="font-mono text-2xl font-semibold tracking-tight tabular-nums text-foreground">
            {formatPercent(semanticScore)}
          </p>
          <p className="mt-1 text-xs font-medium tracking-wide text-muted-foreground uppercase">Semantic signal</p>
          <SignalSegments value={semanticScore} />
        </div>
        <div className="py-4 sm:px-6 sm:py-0">
          {graphEvaluated ? (
            <p className="font-mono text-2xl font-semibold tracking-tight tabular-nums text-foreground">
              {formatPercent(graphSignal)}
            </p>
          ) : (
            <p className="text-2xl font-semibold tracking-tight text-muted-foreground">Not evaluated</p>
          )}
          <p className="mt-1 text-xs font-medium tracking-wide text-muted-foreground uppercase">
            Infrastructure signal
          </p>
          {graphEvaluated ? (
            <SignalSegments value={graphSignal} />
          ) : (
            <p className="mt-2 text-xs text-muted-foreground">
              No infrastructure was observed, so there was nothing to assess. This is not a statement that the
              target has none.
            </p>
          )}
        </div>
        <div className="pt-4 sm:px-6 sm:pt-0">
          <p className={cn("text-2xl font-semibold tracking-tight", context.textClassName)}>{context.label}</p>
          <p className="mt-1 text-xs font-medium tracking-wide text-muted-foreground uppercase">Graph context</p>
          <ul className="mt-2 space-y-0.5 text-xs text-muted-foreground">
            <li>
              {relationshipCount} meaningful relationship{relationshipCount === 1 ? "" : "s"}
            </li>
            <li>
              {relatedDomainCount} related domain{relatedDomainCount === 1 ? "" : "s"}
            </li>
            <li>{DENSITY_LABEL[graphContextStrength]}</li>
          </ul>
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
