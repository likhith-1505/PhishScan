import { CircleAlert } from "lucide-react";
import { Notice } from "@/components/common/notice";
import { formatPercent } from "@/lib/format";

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
    <Notice icon={<CircleAlert className="size-4" aria-hidden />} variant="banner">
      <span className="font-medium">Partial evidence.</span> Some external evidence sources were unavailable (
      {formatPercent(evidenceCoverage)} coverage). The investigation continued with the evidence available.
    </Notice>
  );
}
