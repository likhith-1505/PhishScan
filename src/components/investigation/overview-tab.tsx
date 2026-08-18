import { ArrowRight, ShieldHalf } from "lucide-react";
import { Card } from "@/components/ui/card";
import { SectionHeader } from "@/components/common/section-header";
import { EmptyState } from "@/components/common/empty-state";
import { PartialEvidenceNotice } from "@/components/investigation/partial-evidence-notice";
import { EvidenceSection } from "@/components/investigation/evidence-section";
import { FindingCard } from "@/components/investigation/finding-card";
import { ReasonsList } from "@/components/investigation/reasons-list";
import { ModelEvidence } from "@/components/investigation/signal-comparison";
import { SEVERITY_ORDER } from "@/types/investigation";
import { InvestigationResult } from "@/types/investigation";

interface OverviewTabProps {
  investigation: InvestigationResult;
  onViewInfrastructure: () => void;
  onViewFindings: () => void;
}

/**
 * "What happened?" — a condensed summary, not a re-render of the Findings/
 * Infrastructure/Evidence tabs. Top findings only (full list lives in
 * Findings); infrastructure gets a count-only teaser (full graph lives in
 * Infrastructure) — see the workspace brief's explicit "do not repeat the
 * entire graph and technical evidence here" note.
 */
export function OverviewTab({ investigation, onViewInfrastructure, onViewFindings }: OverviewTabProps) {
  const topFindings = [...investigation.findings]
    .sort((a, b) => SEVERITY_ORDER.indexOf(b.severity) - SEVERITY_ORDER.indexOf(a.severity))
    .slice(0, 2);
  const graph = investigation.infrastructureGraph;

  return (
    <div className="space-y-5">
      <PartialEvidenceNotice evidenceCoverage={investigation.evidenceCoverage} />
      <EvidenceSection investigation={investigation} />

      <div className="grid grid-cols-1 items-start gap-5 lg:grid-cols-2">
        <Card className="p-6">
          <SectionHeader
            title="Top findings"
            description={`${investigation.findings.length} finding(s) total, most severe first.`}
            icon={<ShieldHalf className="size-4" aria-hidden />}
            action={
              investigation.findings.length > 0 ? (
                <button
                  type="button"
                  onClick={onViewFindings}
                  className="inline-flex items-center gap-1 text-xs font-medium text-brand hover:underline"
                >
                  View all
                  <ArrowRight className="size-3 shrink-0" aria-hidden />
                </button>
              ) : undefined
            }
          />
          <div className="mt-5 space-y-3">
            {topFindings.length === 0 ? (
              <EmptyState
                variant="inline"
                title="No findings"
                description="The investigation did not surface any findings to review."
              />
            ) : (
              topFindings.map((finding, index) => (
                <FindingCard key={finding.id} finding={finding} defaultExpanded={index === 0} />
              ))
            )}
          </div>
        </Card>

        <button
          type="button"
          onClick={onViewInfrastructure}
          className="group flex h-full flex-col rounded-md border border-border bg-card p-6 text-left transition-colors hover:border-foreground/25"
        >
          <SectionHeader title="Infrastructure" description="Relationships discovered for this target." />
          <div className="mt-5 grid grid-cols-3 gap-4">
            <div>
              <p className="text-metadata">Nodes</p>
              <p className="text-technical mt-1 text-2xl">{graph.nodes.length}</p>
            </div>
            <div>
              <p className="text-metadata">Relationships</p>
              <p className="text-technical mt-1 text-2xl">{graph.edges.length}</p>
            </div>
            <div>
              <p className="text-metadata">Related domains</p>
              <p className="text-technical mt-1 text-2xl">{investigation.relatedDomainsTotal}</p>
            </div>
          </div>
          <span className="mt-5 inline-flex items-center gap-1 text-xs font-medium text-brand group-hover:underline">
            View full graph
            <ArrowRight className="size-3 shrink-0 transition-transform group-hover:translate-x-0.5" aria-hidden />
          </span>
        </button>
      </div>

      <ReasonsList reasons={investigation.reasons} />

      <ModelEvidence
        semanticScore={investigation.semanticScore}
        graphSignal={investigation.graphSignal}
        graphContextStrength={investigation.graphContextStrength}
        graph={investigation.infrastructureGraph}
        relatedDomainCount={investigation.relatedDomains.length}
        isMock={investigation.isMock}
      />
    </div>
  );
}
