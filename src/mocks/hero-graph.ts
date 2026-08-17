import { InfrastructureGraph, SignalSeverity } from "@/types/investigation";

/**
 * MOCK DATA ONLY — a small, fixed infrastructure graph used purely to
 * illustrate the product on the homepage hero. Not tied to any real
 * investigation; see `mocks/investigations.ts` for the generator that
 * powers actual investigation results. Node/edge types mirror the real
 * backend vocabulary exactly (`InfrastructureNodeType`/`InfrastructureRelation`
 * — see `types/investigation.ts`), so this preview is structurally
 * representative of what a real investigation graph looks like, even
 * though its contents are entirely fabricated for demonstration.
 */
export const HERO_GRAPH: InfrastructureGraph = {
  nodes: [
    { id: "domain", type: "domain", label: "target.example", isSubject: true, severity: SignalSeverity.Suspicious },
    { id: "cert", type: "tls_certificate", label: "TLS Certificate", meta: "Let's Encrypt" },
    { id: "ip", type: "ip", label: "104.21.34.187", meta: "Hosting IP" },
    { id: "asn", type: "asn", label: "AS13335", meta: "Cloud hosting" },
    { id: "nameserver", type: "nameserver", label: "ns1.example-dns.com" },
    { id: "registrar", type: "registrar", label: "NameCheap, Inc." },
    { id: "sibling-a", type: "domain", label: "domain-a.example", severity: SignalSeverity.Suspicious },
    { id: "sibling-b", type: "domain", label: "domain-b.example", severity: SignalSeverity.HighRisk },
  ],
  edges: [
    { id: "e-resolves", source: "domain", target: "ip", relation: "resolves_to" },
    { id: "e-announced", source: "ip", target: "asn", relation: "announced_by" },
    { id: "e-presents", source: "domain", target: "cert", relation: "presents_cert" },
    { id: "e-delegated", source: "domain", target: "nameserver", relation: "delegated_to" },
    { id: "e-registered", source: "domain", target: "registrar", relation: "registered_with" },
    { id: "e-san-a", source: "cert", target: "sibling-a", relation: "shares_san" },
    { id: "e-san-b", source: "cert", target: "sibling-b", relation: "shares_san" },
    { id: "e-structural-a", source: "domain", target: "sibling-a", relation: "structurally_identical_to" },
    { id: "e-structural-b", source: "domain", target: "sibling-b", relation: "structurally_identical_to" },
  ],
};
