import { FileSearch } from "lucide-react";
import { Card } from "@/components/ui/card";
import { SectionHeader } from "@/components/common/section-header";
import { EvidenceList } from "@/components/investigation/evidence-list";
import { buildObservedEvidence } from "@/lib/evidence";
import { InvestigationResult } from "@/types/investigation";

interface EvidenceSectionProps {
  investigation: InvestigationResult;
}

/** Observed, sourced facts — kept visually distinct from the model's judgment above it. */
export function EvidenceSection({ investigation }: EvidenceSectionProps) {
  const items = buildObservedEvidence(investigation);
  return (
    <Card className="p-6">
      <SectionHeader
        title="Observed evidence"
        description="Sourced facts gathered during the investigation, independent of the model's judgment."
        icon={<FileSearch className="size-4" aria-hidden />}
      />
      <EvidenceList items={items} variant="grid" className="mt-5" />
    </Card>
  );
}
