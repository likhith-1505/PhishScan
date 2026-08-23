import { FlaskConical } from "lucide-react";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { ModelStatus } from "@/types/investigation-enums";

interface ModelStatusBadgeProps {
  /** `InvestigationResult.modelStatus` — today, always `Experimental`:
   * detection (semantic, graph, and fusion scoring) is heuristic in this
   * build, independent of whether infrastructure enrichment itself is real.
   * See `backend/README.md`'s "What this build deliberately does not do".
   *
   * Was a boolean named `isMock`, which read as a claim about the *data*.
   * The data is real; the detector is what is experimental. */
  modelStatus: ModelStatus;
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
export function ModelStatusBadge({ modelStatus, className }: ModelStatusBadgeProps) {
  if (modelStatus !== ModelStatus.Experimental) return null;

  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span
          className={className ?? "inline-flex w-fit items-center gap-1.5 rounded-md border border-border bg-muted px-2.5 py-1 text-[10.5px] font-medium tracking-wide text-muted-foreground uppercase"}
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
