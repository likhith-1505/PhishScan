import { Fingerprint } from "lucide-react";
import { Card } from "@/components/ui/card";
import { SectionHeader } from "@/components/common/section-header";
import { ScoreMeter } from "@/components/investigation/score-meter";
import { EvidenceSignal } from "@/types/investigation";

interface SemanticAnalysisCardProps {
  score: number;
  signals: EvidenceSignal[];
}

/** URL-semantics heuristic result: a single score plus the plain-language signals behind it. */
export function SemanticAnalysisCard({ score, signals }: SemanticAnalysisCardProps) {
  return (
    <Card className="p-6">
      <SectionHeader
        title="Semantic analysis"
        description="Patterns in the URL's structure and wording."
        icon={<Fingerprint className="size-4" aria-hidden />}
      />
      <ScoreMeter label="Semantic signal" value={score} fillClassName="bg-foreground" className="mt-5" />
      <div className="mt-5">
        <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">Signals</p>
        <ul className="mt-2 space-y-1.5">
          {signals.map((signal) => (
            <li key={signal.id} className="flex items-baseline gap-2 text-sm text-foreground">
              <span aria-hidden className="text-muted-foreground">
                –
              </span>
              {signal.label}
            </li>
          ))}
        </ul>
      </div>
    </Card>
  );
}
