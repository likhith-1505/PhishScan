import { ErrorState } from "@/components/common/error-state";

interface InvestigationErrorProps {
  /**
   * `failed` — the investigation request itself errored.
   * `unavailable` — the investigation completed but expected data is missing.
   * `not_found` — a reopen-by-id request found no matching investigation.
   */
  variant?: "failed" | "unavailable" | "not_found";
  description?: string;
  onRetry?: () => void;
}

const COPY = {
  failed: {
    title: "Investigation failed",
    description: "We couldn't complete the analysis for this URL.",
  },
  unavailable: {
    title: "Data unavailable",
    description: "Part of this investigation's data couldn't be loaded.",
  },
  not_found: {
    title: "Investigation not found",
    description: "This investigation doesn't exist, or isn't available in this session.",
  },
} as const;

/** Investigation-specific error presentation. Never surfaces raw errors or stack traces. */
export function InvestigationError({ variant = "failed", description, onRetry }: InvestigationErrorProps) {
  const copy = COPY[variant];
  return <ErrorState title={copy.title} description={description ?? copy.description} onRetry={onRetry} />;
}
