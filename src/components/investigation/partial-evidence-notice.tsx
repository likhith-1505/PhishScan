import { CircleAlert } from "lucide-react";

interface PartialEvidenceNoticeProps {
  evidenceCoverage: number;
}

/**
 * Surfaces the real, backend-reported `evidenceCoverage` figure as an
 * honest "some sources were unavailable" notice, rather than only burying
 * it in a metric bar. Never a guess about *which* provider failed — the
 * backend doesn't expose that at the result level, so the copy stays
 * general. Renders nothing at full coverage.
 */
export function PartialEvidenceNotice({ evidenceCoverage }: PartialEvidenceNoticeProps) {
  if (evidenceCoverage >= 100) return null;

  return (
    <div className="flex items-start gap-2.5 border-b border-amber-200 bg-amber-50 py-3 text-amber-800 dark:border-amber-900/50 dark:bg-amber-950/20 dark:text-amber-300">
      <CircleAlert className="mt-0.5 size-4 shrink-0" aria-hidden />
      <p className="text-sm">
        <span className="font-medium">Partial evidence.</span> Some external evidence sources were unavailable
        ({Math.round(evidenceCoverage)}% coverage). The investigation continued with the evidence available.
      </p>
    </div>
  );
}
