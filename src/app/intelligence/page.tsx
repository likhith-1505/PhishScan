import type { Metadata } from "next";
import { Fingerprint, GitBranch, Landmark, ScanSearch, Server, ShieldCheck, Waypoints } from "lucide-react";
import { Container } from "@/components/layout/container";
import { Card } from "@/components/ui/card";
import { SectionHeader } from "@/components/common/section-header";
import { Divider } from "@/components/common/divider";

export const metadata: Metadata = {
  title: "Intelligence — PhishScan",
  description: "The infrastructure intelligence categories PhishScan analyzes for every investigation.",
};

const INTELLIGENCE_CATEGORIES = [
  {
    icon: Fingerprint,
    title: "Domain",
    description:
      "Hostname structure, subdomain depth, and character patterns associated with credential-harvesting or brand-impersonation lures.",
  },
  {
    icon: Server,
    title: "IP",
    description: "The hosting IP a domain resolves to, and the infrastructure footprint it actually depends on.",
  },
  {
    icon: Waypoints,
    title: "ASN",
    description: "The autonomous system and organization announcing that IP — who actually operates the hosting.",
  },
  {
    icon: ShieldCheck,
    title: "Certificates",
    description:
      "TLS certificate issuance and certificate-transparency evidence, including when no logged certificate exists.",
  },
  {
    icon: GitBranch,
    title: "Relationships",
    description: "Shared hosting, certificates, or registrars connecting this domain to other known domains.",
  },
  {
    icon: Landmark,
    title: "Registrar & nameservers",
    description: "Registration and delegation evidence — who registered a domain, and who resolves it.",
  },
] as const;

export default function IntelligencePage() {
  return (
    <Container className="py-12">
      <div className="max-w-2xl">
        <p className="text-xs font-semibold tracking-[0.2em] text-muted-foreground uppercase">Intelligence</p>
        <h1 className="mt-2 text-2xl font-semibold tracking-tight text-foreground">
          Infrastructure intelligence, not just a URL string
        </h1>
        <p className="mt-3 text-sm leading-relaxed text-muted-foreground">
          PhishScan treats a URL as an entry point into a chain of infrastructure that can be inspected. Every
          investigation gathers evidence across the categories below, then surfaces it as a graph of real
          relationships — not an inferred or fabricated one.
        </p>
      </div>

      <Divider className="my-8" />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {INTELLIGENCE_CATEGORIES.map(({ icon: Icon, title, description }) => (
          <Card key={title} className="p-5">
            <SectionHeader title={title} icon={<Icon className="size-4" aria-hidden />} compact />
            <p className="mt-2.5 text-sm leading-relaxed text-muted-foreground">{description}</p>
          </Card>
        ))}
      </div>

      <Divider className="my-8" />

      <Card className="p-6">
        <SectionHeader
          title="Risk score, model confidence, and evidence coverage"
          icon={<ScanSearch className="size-4" aria-hidden />}
          description="Three numbers, not one, because a single score understates uncertainty."
        />
        <div className="mt-4 grid grid-cols-1 gap-4 text-sm leading-relaxed text-muted-foreground sm:grid-cols-3">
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
      </Card>
    </Container>
  );
}
