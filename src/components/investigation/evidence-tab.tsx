import { SemanticAnalysisCard } from "@/components/investigation/semantic-analysis-card";
import { TechnicalAnalysis } from "@/components/investigation/technical-analysis";
import { EvidenceTimeline } from "@/components/investigation/evidence-timeline";
import { DiagnosticsPanel } from "@/components/investigation/diagnostics-panel";
import { InvestigationResult } from "@/types/investigation";

interface EvidenceTabProps {
  investigation: InvestigationResult;
}

/** The dense evidence workspace: technical facts, semantic signals, a chronological timeline, and diagnostics. */
export function EvidenceTab({ investigation }: EvidenceTabProps) {
  return (
    <div className="space-y-5">
      <TechnicalAnalysis investigation={investigation} defaultExpanded />
      <SemanticAnalysisCard score={investigation.semanticScore} signals={investigation.semanticSignals} />
      <EvidenceTimeline investigation={investigation} />
      <DiagnosticsPanel diagnostics={investigation.diagnostics} />
    </div>
  );
}
