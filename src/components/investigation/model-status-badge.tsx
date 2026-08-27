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
 * score, and signal strengths are produced by deterministic heuristics
 * (`LexicalSemanticDetector`, `StructuralGraphDetector`, `WeightedFusion`) —
 * not a trained model, calibrated classifier, or validated detector. Only
 * labeled here, never on the infrastructure evidence itself, which can be
 * genuinely real (DNS/RDAP/crt.sh/ASN) independent of this flag. Never
 * rendered as an inline claim of accuracy either way — just an honest state.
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
          Heuristic assessment · Experimental
        </span>
      </TooltipTrigger>
      <TooltipContent className="max-w-[16rem] text-left text-pretty">
        The verdict, risk score, and semantic/infrastructure signal strengths come from deterministic rules, not a
        trained or validated phishing classifier. No calibrated probability or model confidence is produced.
        Infrastructure evidence itself is gathered independently and can be real.
      </TooltipContent>
    </Tooltip>
  );
}
