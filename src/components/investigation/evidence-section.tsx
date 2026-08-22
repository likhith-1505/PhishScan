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
      {/* Same divided-cell rhythm as the snapshot band above it — these were
          two different dense-metadata treatments stacked on one screen, and
          the 5-item set left a lone orphan cell in a rigid 4-column grid. */}
      <div className="mt-2.5 flex flex-wrap divide-x divide-border">
        {items.map((item, index) => (
          <div key={`${item.type}-${index}`} className="min-w-[10rem] flex-1 px-4 py-1.5 first:pl-0">
            <p className="text-metadata">{item.label}</p>
            <p className="mt-1 truncate text-sm font-medium text-foreground" title={item.value}>
              {item.value}
            </p>
            {item.source ? (
              <p className="mt-0.5 text-[11px] text-muted-foreground">{sourceLabel(item.source)}</p>
            ) : null}
          </div>
        ))}
      </div>
    </div>
  );
}
