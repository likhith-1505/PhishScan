import type { Metadata } from "next";
import { Container } from "@/components/layout/container";
import { PageHeader } from "@/components/layout/page-header";
import { InfrastructureGraphCanvas } from "@/components/investigation/infrastructure-graph";
import { RELATION_LABEL } from "@/lib/graph-labels";
import { ILLUSTRATIVE_GRAPH } from "@/components/marketing/illustrative-graph";
import type { InfrastructureNodeType } from "@/types/investigation";

export const metadata: Metadata = {
  title: "Intelligence — PhishScan",
  description: "The infrastructure intelligence PhishScan gathers for every investigation.",
};

const NODE_TYPES: { type: InfrastructureNodeType; label: string; description: string }[] = [
  { type: "domain", label: "Domain", description: "The URL's hostname, and any structurally related domains." },
  { type: "ip", label: "IP", description: "The address a domain currently resolves to." },
  { type: "asn", label: "ASN", description: "The autonomous system announcing that IP — who operates the hosting." },
  { type: "registrar", label: "Registrar", description: "Who the domain is registered through." },
  { type: "nameserver", label: "Nameserver", description: "Who resolves the domain — its DNS delegation." },
  { type: "tls_certificate", label: "TLS certificate", description: "Issued certificates, sourced from certificate transparency logs." },
];

const EVIDENCE_SOURCES = [
  { label: "DNS", description: "Resolution records: A/AAAA, NS, and related record types." },
  { label: "RDAP", description: "Registration data — registrar, registrant organization, registration date." },
  { label: "crt.sh", description: "Certificate transparency logs — issued certificates and their SANs." },
  { label: "ASN", description: "Routing/allocation data — which network operator announces an IP." },
];

export default function IntelligencePage() {
  return (
    <Container className="py-10">
      <PageHeader
        eyebrow="Intelligence"
        title="Infrastructure intelligence, not just a URL string"
        description="PhishScan treats a URL as an entry point into a chain of infrastructure that can be inspected. Every investigation gathers evidence across domain, IP, ASN, certificate, registrar and nameserver data, then surfaces it as a graph of real relationships — never an inferred or fabricated one."
      />

      <div className="mt-8 grid grid-cols-1 gap-8 lg:grid-cols-[minmax(0,1.35fr)_minmax(0,0.65fr)]">
        <div>
          <div className="surface-lit elevation-2 overflow-hidden rounded-xl border border-border bg-surface-1">
            <div className="flex items-center justify-between gap-3 border-b border-border px-4 py-2.5">
              <p className="text-metadata">Threat graph</p>
              <span className="text-metadata rounded-md border border-border px-1.5 py-0.5">
                Demonstration data
              </span>
            </div>
            <InfrastructureGraphCanvas graph={ILLUSTRATIVE_GRAPH} className="h-[28rem] !rounded-none !border-0 !bg-transparent lg:h-[34rem]" />
          </div>
          <p className="mt-2.5 text-[11px] leading-relaxed text-muted-foreground">
            The graph shape a real investigation produces — see{" "}
            <span className="text-technical text-[11px]">/investigate</span> for a live result.
          </p>
        </div>

        <div className="space-y-6">
          <div>
            <p className="text-metadata">Node types</p>
            <dl className="mt-2 divide-y divide-border rounded-md border border-border">
              {NODE_TYPES.map((node) => (
                <div key={node.type} className="flex items-start justify-between gap-4 px-4 py-2.5">
                  <dt className="text-technical shrink-0 text-xs">{node.label}</dt>
                  <dd className="text-right text-xs text-muted-foreground">{node.description}</dd>
                </div>
              ))}
            </dl>
          </div>

          <div>
            <p className="text-metadata">Relationships</p>
            <dl className="mt-2 divide-y divide-border rounded-md border border-border">
              {(Object.keys(RELATION_LABEL) as (keyof typeof RELATION_LABEL)[]).map((relation) => (
                <div key={relation} className="flex items-center justify-between gap-4 px-4 py-2">
                  <dt className="text-technical text-xs">{relation}</dt>
                  <dd className="text-xs text-muted-foreground">{RELATION_LABEL[relation]}</dd>
                </div>
              ))}
            </dl>
          </div>
        </div>
      </div>

      <div className="mt-10 border-t border-border pt-8">
        <p className="text-metadata">Evidence sources</p>
        <div className="mt-2.5 grid grid-cols-2 gap-px overflow-hidden rounded-md border border-border bg-border sm:grid-cols-4">
          {EVIDENCE_SOURCES.map((source) => (
            <div key={source.label} className="bg-card px-4 py-3.5">
              <p className="text-technical text-sm">{source.label}</p>
              <p className="mt-1 text-xs leading-relaxed text-muted-foreground">{source.description}</p>
            </div>
          ))}
        </div>
      </div>

      <div className="mt-10 border-t border-border pt-8">
        <p className="text-metadata">Risk score, model confidence, and evidence coverage</p>
        <p className="mt-1.5 max-w-2xl text-sm text-muted-foreground">
          Three numbers, not one, because a single score understates uncertainty.
        </p>
        <div className="mt-4 grid grid-cols-1 gap-6 text-sm leading-relaxed text-muted-foreground sm:grid-cols-3">
          <p>
            <span className="font-medium text-foreground">Risk score</span> reflects how strongly the aggregated
            evidence points toward malicious intent, on a 0–100 scale.
          </p>
          <p>
            <span className="font-medium text-foreground">Model confidence</span> reflects how certain the
            underlying analysis is in that score, independent of how risky the result looks.
          </p>
          <p>
            <span className="font-medium text-foreground">Evidence coverage</span> reflects how much corroborating
            data — DNS, certificate, registrar, network — was actually available to reach that conclusion.
          </p>
        </div>
      </div>
    </Container>
  );
}
