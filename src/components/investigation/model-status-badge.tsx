import { FlaskConical } from "lucide-react";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";

interface ModelStatusBadgeProps {
  /** `InvestigationResult.isMock` — today, always `true`: detection (semantic,
   * graph, and fusion scoring) is still a deterministic mock in this build,
   * independent of whether infrastructure enrichment itself is real. See
   * `backend/README.md`'s "What this build deliberately does not do". */
  isMock: boolean;
  className?: string;
}

/**
 * The one place this distinction has to be unambiguous: the verdict, risk
 * score, and model signal strengths are not yet a production phishing
 * classifier — only labeled here, never on the infrastructure evidence
 * itself, which can be genuinely real (DNS/RDAP/crt.sh/ASN) independent of
 * this flag. Never rendered as an inline claim of accuracy either way —
 * just an honest state.
 */
export function ModelStatusBadge({ isMock, className }: ModelStatusBadgeProps) {
  if (!isMock) return null;

  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span
          className={className ?? "inline-flex w-fit items-center gap-1.5 rounded-full border border-border bg-muted px-2.5 py-1 text-[10.5px] font-medium tracking-wide text-muted-foreground uppercase"}
        >
          <FlaskConical className="size-3" aria-hidden />
          Model assessment · Experimental
        </span>
      </TooltipTrigger>
      <TooltipContent className="max-w-[15rem] text-left text-pretty">
        Risk score, model confidence, and semantic/infrastructure signal strengths come from a development-build
        model, not a production phishing classifier. Infrastructure evidence itself is gathered independently and
        can be real.
      </TooltipContent>
    </Tooltip>
  );
}
