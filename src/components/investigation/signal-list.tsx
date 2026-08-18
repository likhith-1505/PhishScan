import { Card } from "@/components/ui/card";
import { SectionHeader } from "@/components/common/section-header";
import { StatusBadge } from "@/components/common/status-badge";
import { EmptyState } from "@/components/common/empty-state";
import { SIGNAL_SEVERITY_DISPLAY } from "@/lib/risk";
import { EvidenceSignal } from "@/types/investigation";

interface SignalListProps {
  title: string;
  description?: string;
  icon?: React.ReactNode;
  signals: EvidenceSignal[];
}

/** Renders a titled card of evidence signals, used for both semantic and infrastructure evidence. */
export function SignalList({ title, description, icon, signals }: SignalListProps) {
  return (
    <Card className="p-6">
      <SectionHeader title={title} description={description} icon={icon} />
      <div className="mt-5">
        {signals.length === 0 ? (
          <EmptyState variant="inline" title="No signals detected" description="This category did not surface any evidence." />
        ) : (
          <ul className="divide-y divide-border">
            {signals.map((signal) => (
              <li key={signal.id} className="flex items-start justify-between gap-4 py-3 first:pt-0 last:pb-0">
                <div>
                  <p className="text-sm font-medium text-foreground">{signal.label}</p>
                  <p className="mt-0.5 text-sm text-muted-foreground">{signal.description}</p>
                  {signal.detail ? (
                    <p className="mt-1 font-mono text-xs text-muted-foreground">{signal.detail}</p>
                  ) : null}
                </div>
                <StatusBadge display={SIGNAL_SEVERITY_DISPLAY[signal.severity]} size="sm" className="mt-0.5 shrink-0" />
              </li>
            ))}
          </ul>
        )}
      </div>
    </Card>
  );
}
