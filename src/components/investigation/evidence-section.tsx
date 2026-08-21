import { buildObservedEvidence } from "@/lib/evidence";
import { sourceLabel } from "@/lib/evidence-source";
import { InvestigationResult } from "@/types/investigation";

interface EvidenceSectionProps {
  investigation: InvestigationResult;
}

/**
 * Observed, sourced facts — deliberately rendered as a dense flush strip
 * directly under the workspace header rather than a boxed card, so it reads
 * as fixed context for the investigation (like the header above it) rather
 * than the first of a stack of identical panels below.
 */
export function EvidenceSection({ investigation }: EvidenceSectionProps) {
  const items = buildObservedEvidence(investigation);
  return (
    <div className="border-b border-border py-4">
      <p className="text-metadata">Observed evidence</p>
      <div className="mt-3 grid grid-cols-2 gap-x-6 gap-y-3 sm:grid-cols-4">
        {items.map((item, index) => (
          <div key={`${item.type}-${index}`}>
            <p className="text-metadata">{item.label}</p>
            <p className="mt-0.5 truncate text-sm font-medium text-foreground" title={item.value}>
              {item.value}
            </p>
            {item.source ? <p className="mt-0.5 text-[11px] text-muted-foreground">{sourceLabel(item.source)}</p> : null}
          </div>
        ))}
      </div>
    </div>
  );
}
