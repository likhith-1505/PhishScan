import { Network } from "lucide-react";
import { Card } from "@/components/ui/card";
import { SectionHeader } from "@/components/common/section-header";
import { Metric } from "@/components/common/metric";
import { InfrastructureGraphCanvas } from "@/components/investigation/infrastructure-graph";
import { GRAPH_CONTEXT_DISPLAY, type MetricTone } from "@/lib/risk";
import { GraphContextStrength, InfrastructureGraph } from "@/types/investigation";

const GRAPH_CONTEXT_TONE: Record<GraphContextStrength, MetricTone> = {
  [GraphContextStrength.Limited]: "warning",
  [GraphContextStrength.Moderate]: "default",
  [GraphContextStrength.Rich]: "positive",
};

interface GraphContextCardProps {
  graph: InfrastructureGraph;
  graphSignal: number;
  graphContextStrength: GraphContextStrength;
  relatedDomainsTotal: number;
  suspiciousNeighborsCount: number;
}

/** Infrastructure analysis: the graph model's summary numbers plus the interactive relationship graph itself. */
export function GraphContextCard({
  graph,
  graphSignal,
  graphContextStrength,
  relatedDomainsTotal,
  suspiciousNeighborsCount,
}: GraphContextCardProps) {
  const context = GRAPH_CONTEXT_DISPLAY[graphContextStrength];

  return (
    <Card className="p-6">
      <SectionHeader
        title="Infrastructure analysis"
        description="The target domain has been evaluated against its known infrastructure relationships."
        icon={<Network className="size-4" aria-hidden />}
      />

      <div className="mt-5 grid grid-cols-2 gap-4 sm:grid-cols-4">
        <Metric label="Graph signal" value={`${Math.round(graphSignal)}%`} />
        <Metric label="Graph context" value={context.label} tone={GRAPH_CONTEXT_TONE[graphContextStrength]} />
        <Metric label="Related nodes" value={relatedDomainsTotal} />
        <Metric
          label="Suspicious neighbours"
          value={suspiciousNeighborsCount}
          tone={suspiciousNeighborsCount > 0 ? "warning" : "default"}
        />
      </div>

      <p className="mt-4 text-xs text-muted-foreground">
        Graph context indicates how much useful infrastructure information was available for this investigation.
        Limited context does not mean the domain is safe.
      </p>

      <InfrastructureGraphCanvas graph={graph} showControls className="mt-5 h-[28rem]" />
    </Card>
  );
}
