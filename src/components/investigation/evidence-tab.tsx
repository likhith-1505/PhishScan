import { SemanticAnalysisCard } from "@/components/investigation/semantic-analysis-card";
import { TechnicalAnalysis } from "@/components/investigation/technical-analysis";
import { EvidenceTimeline } from "@/components/investigation/evidence-timeline";
import { EvidenceExplorer } from "@/components/investigation/evidence-explorer";
import { EvidenceNavigationTarget } from "@/components/investigation/evidence-list";
import { DiagnosticsPanel } from "@/components/investigation/diagnostics-panel";
import { InvestigationResult } from "@/types/investigation";

interface EvidenceTabProps {
  investigation: InvestigationResult;
  onNavigateToEntity?: (target: EvidenceNavigationTarget) => void;
}

/** The dense evidence workspace: every evidence item (filterable/searchable), technical facts, semantic signals, a chronological timeline, and diagnostics. */
export function EvidenceTab({ investigation, onNavigateToEntity }: EvidenceTabProps) {
  return (
    <div className="space-y-5">
      <EvidenceExplorer investigation={investigation} onNavigateToEntity={onNavigateToEntity} />
      <TechnicalAnalysis investigation={investigation} defaultExpanded />
      <SemanticAnalysisCard score={investigation.semanticScore} signals={investigation.semanticSignals} />
      <EvidenceTimeline investigation={investigation} onNavigateToEntity={onNavigateToEntity} />
      <DiagnosticsPanel
        diagnostics={investigation.diagnostics}
        enrichmentProvenance={investigation.enrichmentProvenance}
      />
    </div>
  );
}
