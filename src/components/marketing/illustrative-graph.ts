import { EvidenceProvenance, EvidenceSource, InfrastructureGraph, SignalSeverity } from "@/types/investigation";

/** Every node and edge on this illustration is invented, and says so. */
function fake(source: EvidenceSource): EvidenceProvenance {
  return { source, status: "simulated" };
}

/**
 * A fixed, hand-authored graph used purely to illustrate the product's shape
 * on the marketing pages. It is a diagram, not an investigation: it is never
 * produced by, fetched from, or substituted for the investigation pipeline,
 * and nothing in `app/investigate` can reach it.
 *
 * It lives under `components/marketing/` rather than a `mocks/` directory
 * precisely so its role is unambiguous — the client-side investigation
 * generator that used to sit beside it has been deleted, and the application
 * now renders backend results or an explicit unavailable state, nothing else. Node/edge types mirror the real
 * backend vocabulary exactly (`InfrastructureNodeType`/`InfrastructureRelation`
 * — see `types/investigation.ts`), so this preview is structurally
 * representative of what a real investigation graph looks like, even
 * though its contents are entirely fabricated for demonstration — which is
 * why every node and edge carries `status: "simulated"` provenance, the same
 * as any other fabricated evidence in the product. The domains are all under
 * `.example` (RFC 2606), so nothing here names a real target.
 */
export const ILLUSTRATIVE_GRAPH: InfrastructureGraph = {
  nodes: [
    { id: "domain", type: "domain", label: "target.example", isSubject: true, severity: SignalSeverity.Suspicious, provenance: fake("target") },
    { id: "cert", type: "tls_certificate", label: "TLS Certificate", meta: "Let's Encrypt", provenance: fake("live_tls") },
    { id: "ip", type: "ip", label: "104.21.34.187", meta: "Hosting IP", provenance: fake("dns") },
    { id: "asn", type: "asn", label: "AS13335", meta: "Cloud hosting", provenance: fake("asn") },
    { id: "nameserver", type: "nameserver", label: "ns1.example-dns.com", provenance: fake("dns") },
    { id: "registrar", type: "registrar", label: "NameCheap, Inc.", provenance: fake("rdap") },
    { id: "sibling-a", type: "domain", label: "domain-a.example", severity: SignalSeverity.Suspicious, provenance: fake("certificate_transparency") },
    { id: "sibling-b", type: "domain", label: "domain-b.example", severity: SignalSeverity.HighRisk, provenance: fake("certificate_transparency") },
  ],
  edges: [
    { id: "e-resolves", source: "domain", target: "ip", relation: "resolves_to", provenance: fake("dns") },
    { id: "e-announced", source: "ip", target: "asn", relation: "announced_by", provenance: fake("asn") },
    { id: "e-presents", source: "domain", target: "cert", relation: "presents_cert", provenance: fake("live_tls") },
    { id: "e-delegated", source: "domain", target: "nameserver", relation: "delegated_to", provenance: fake("dns") },
    { id: "e-registered", source: "domain", target: "registrar", relation: "registered_with", provenance: fake("rdap") },
    { id: "e-san-a", source: "cert", target: "sibling-a", relation: "shares_san", provenance: fake("certificate_transparency") },
    { id: "e-san-b", source: "cert", target: "sibling-b", relation: "shares_san", provenance: fake("certificate_transparency") },
    { id: "e-structural-a", source: "domain", target: "sibling-a", relation: "structurally_identical_to", provenance: fake("derived-from-observation") },
    { id: "e-structural-b", source: "domain", target: "sibling-b", relation: "structurally_identical_to", provenance: fake("derived-from-observation") },
  ],
};
