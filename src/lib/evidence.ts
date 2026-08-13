import { formatDate, formatRelativeTime, NOT_AVAILABLE } from "@/lib/format";
import { Evidence, InvestigationResult } from "@/types/investigation";

/**
 * Builds the compact "observed evidence" row set shown in the Evidence
 * section — plain, sourced facts, kept separate from the model's judgment.
 * Centralized here (rather than inline in a component) so the mapping from
 * investigation fields to displayed facts lives in exactly one place.
 */
export function buildObservedEvidence(investigation: InvestigationResult): Evidence[] {
  const items: Evidence[] = [
    {
      type: "domain",
      label: "Domain",
      value: investigation.domain,
      source: "URL",
    },
    {
      type: "first_observed",
      label: "First observed",
      value: investigation.infrastructure.registeredOn
        ? formatDate(investigation.infrastructure.registeredOn)
        : NOT_AVAILABLE,
      source: "Registration record",
    },
  ];

  if (investigation.certificate) {
    items.push({
      type: "certificate_issued",
      label: "Certificate",
      value: `Issued ${formatRelativeTime(investigation.certificate.validFrom)}`,
      source: "Certificate transparency",
    });
  }

  items.push(
    {
      type: "related_domains",
      label: "Related domains",
      value: `${investigation.relatedDomainsTotal}`,
      source: "Infrastructure analysis",
    },
    {
      type: "suspicious_neighbors",
      label: "Suspicious neighbours",
      value: `${investigation.suspiciousNeighborsCount}`,
      source: "Infrastructure analysis",
    },
  );

  return items;
}
