import { InfrastructureRelation } from "@/types/investigation";

/**
 * Single source of truth for how an `InfrastructureRelation` reads in the
 * UI. Shared by the graph canvas (edge labels, when the backend didn't
 * supply an explicit `edge.label`) and the related-domains panel, so the
 * two never describe the same relation type with different wording.
 *
 * These are display strings for a real backend-provided relation, never an
 * invented relationship — see `types/investigation.ts`'s doc comment on
 * `InfrastructureRelation` for what each value actually means.
 */
export const RELATION_LABEL: Record<InfrastructureRelation, string> = {
  resolves_to: "Resolves to",
  announced_by: "Announced by",
  registered_with: "Registered with",
  delegated_to: "Delegated to",
  presents_cert: "Presents certificate",
  observed_in_ct: "Observed in CT log",
  shares_san: "Shares certificate SAN",
  structurally_identical_to: "Structurally identical",
};
