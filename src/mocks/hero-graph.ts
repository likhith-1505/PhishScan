import { InfrastructureGraph, SignalSeverity } from "@/types/investigation";

/**
 * MOCK DATA ONLY — a small, fixed infrastructure graph used purely to
 * illustrate the product on the homepage hero. Not tied to any real
 * investigation; see `mocks/investigations.ts` for the generator that
 * powers actual investigation results.
 */
export const HERO_GRAPH: InfrastructureGraph = {
  nodes: [
    { id: "domain", type: "domain", label: "target.example", isSubject: true, severity: SignalSeverity.Suspicious },
    { id: "cert", type: "certificate", label: "TLS Certificate", meta: "Let's Encrypt" },
    { id: "ip", type: "ip", label: "104.21.34.187", meta: "Hosting IP" },
    { id: "asn", type: "asn", label: "AS13335", meta: "Cloud hosting" },
    { id: "sibling-a", type: "domain", label: "domain-a.com", severity: SignalSeverity.Suspicious },
    { id: "sibling-b", type: "domain", label: "domain-b.com", severity: SignalSeverity.HighRisk },
  ],
  edges: [
    { id: "e-resolves", source: "domain", target: "ip", relation: "resolves_to", label: "resolves to" },
    { id: "e-announced", source: "ip", target: "asn", relation: "shares_asn", label: "announced by" },
    { id: "e-presents", source: "domain", target: "cert", relation: "shares_certificate", label: "presents cert" },
    { id: "e-shared-a", source: "cert", target: "sibling-a", relation: "shares_certificate", label: "shared with" },
    { id: "e-shared-b", source: "cert", target: "sibling-b", relation: "shares_certificate", label: "shared with" },
  ],
};
