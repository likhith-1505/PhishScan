import { formatDate, formatRelativeTime, NOT_AVAILABLE } from "@/lib/format";
import { Evidence, InvestigationResult } from "@/types/investigation";

/**
 * Builds the compact "observed evidence" row set shown in the Evidence
 * section — plain, sourced facts, kept separate from the model's judgment.
 * Centralized here (rather than inline in a component) so the mapping from
 * investigation fields to displayed facts lives in exactly one place.
 *
 * `source` values are the same canonical ids `lib/evidence-source.ts` maps
 * for every other evidence source in the app (the graph inspector,
 * findings' evidence, the Assessment tab's provider grid) — this used to
 * invent its own parallel vocabulary ("URL", "Registration record",
 * "Certificate transparency" with a lowercase "t") that read differently
 * from the same underlying source everywhere else it appeared.
 */
export function buildObservedEvidence(investigation: InvestigationResult): Evidence[] {
  const items: Evidence[] = [
    {
      type: "domain",
      label: "Domain",
      value: investigation.domain,
      source: "target",
    },
    {
      type: "first_observed",
      label: "First observed",
      value: investigation.infrastructure.registeredOn
        ? formatDate(investigation.infrastructure.registeredOn)
        : NOT_AVAILABLE,
      source: "rdap",
    },
  ];

  if (investigation.certificate) {
    items.push({
      type: "certificate_issued",
      label: "Certificate",
      value: `Issued ${formatRelativeTime(investigation.certificate.validFrom)}`,
      source: "certificate_transparency",
    });
  }

  items.push(
    {
      type: "related_domains",
      label: "Related domains",
      value: `${investigation.relatedDomainsTotal}`,
      source: "derived-from-observation",
    },
    {
      type: "suspicious_neighbors",
      label: "Suspicious neighbours",
      value: `${investigation.suspiciousNeighborsCount}`,
      source: "derived-from-observation",
    },
  );

  return items;
}
