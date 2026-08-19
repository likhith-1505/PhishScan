import { ShieldHalf } from "lucide-react";
import { Card } from "@/components/ui/card";
import { SectionHeader } from "@/components/common/section-header";
import { EmptyState } from "@/components/common/empty-state";
import { FindingCard } from "@/components/investigation/finding-card";
import { EvidenceNavigationTarget } from "@/components/investigation/evidence-list";
import { SEVERITY_ORDER, Finding, InfrastructureGraph } from "@/types/investigation";

interface FindingListProps {
  findings: Finding[];
  graph?: InfrastructureGraph;
  onNavigateToEntity?: (target: EvidenceNavigationTarget) => void;
}

/** Key Findings — the curated, expandable summary of what the investigation surfaced. */
export function FindingList({ findings, graph, onNavigateToEntity }: FindingListProps) {
  const sorted = [...findings].sort(
    (a, b) => SEVERITY_ORDER.indexOf(b.severity) - SEVERITY_ORDER.indexOf(a.severity),
  );

  return (
    <Card className="p-6">
      <SectionHeader
        title="Key findings"
        description="The most important, individually-inspectable findings from this investigation."
        icon={<ShieldHalf className="size-4" aria-hidden />}
      />
      <div className="mt-5 space-y-3">
        {sorted.length === 0 ? (
          <EmptyState variant="inline" title="No findings" description="The investigation did not surface any findings to review." />
        ) : (
          sorted.map((finding, index) => (
            <FindingCard
              key={finding.id}
              finding={finding}
              defaultExpanded={index === 0}
              graph={graph}
              onNavigateToEntity={onNavigateToEntity}
            />
          ))
        )}
      </div>
    </Card>
  );
}
