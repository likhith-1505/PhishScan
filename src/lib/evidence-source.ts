import { NOT_AVAILABLE } from "@/lib/format";

/**
 * The single, canonical mapping from an internal evidence/provenance source
 * identifier to its display label. Internal ids stay stable (never a
 * provider's own marketing name) — this is the one place that vocabulary
 * gets translated for display, shared by the infrastructure graph
 * (Node/Relationship Inspector), investigation comparison, findings'
 * evidence, and the Assessment Center's provider-availability panel, so the
 * same source never reads differently in two places.
 */
export const SOURCE_LABEL: Record<string, string> = {
  dns: "DNS",
  rdap: "RDAP",
  certificate_transparency: "Certificate Transparency",
  // Certificate transparency is the one enrichment source with two
  // independent services behind it, so investigation diagnostics carry a row
  // per service alongside the combined one. The `<source>:<service>` shape
  // comes from the backend's orchestrator.
  "certificate_transparency:crt_sh": "Certificate Transparency · crt.sh",
  "certificate_transparency:cert_spotter": "Certificate Transparency · Cert Spotter",
  live_tls: "Live TLS",
  asn: "ASN",
  target: "Target Input",
  "derived-from-observation": "Derived Observation",
  url_semantics: "URL Semantics",
  model: "System",
};

/** Falls back to the raw id (never blank) for a source this mapping doesn't know about yet — visible drift, not a silent gap. */
export function sourceLabel(source: string | undefined | null): string {
  if (!source) return NOT_AVAILABLE;
  return SOURCE_LABEL[source] ?? source;
}

/**
 * §18: OBSERVED vs DERIVED. Every evidence source is a direct provider
 * observation except `"derived-from-observation"`, which is computed by
 * comparing separately-observed facts (e.g. two domains' independently
 * observed certificates sharing a SAN entry) rather than reported directly
 * by any single provider. The graph edge/evidence item is real either way
 * — this only distinguishes how it was established.
 */
export function isDerivedSource(source: string | undefined | null): boolean {
  return source === "derived-from-observation";
}
