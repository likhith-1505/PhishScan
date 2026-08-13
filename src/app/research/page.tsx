import type { Metadata } from "next";
import { Fingerprint, GitBranch, Network, ScanSearch, ShieldCheck } from "lucide-react";
import { Container } from "@/components/layout/container";
import { Card } from "@/components/ui/card";
import { SectionHeader } from "@/components/common/section-header";
import { Divider } from "@/components/common/divider";

export const metadata: Metadata = {
  title: "Research — PhishScan",
  description: "The methodology behind PhishScan's URL and infrastructure analysis.",
};

const PIPELINE_STAGES = [
  {
    icon: Fingerprint,
    title: "URL semantic analysis",
    description:
      "The hostname, path, and query structure are parsed for patterns associated with credential-harvesting and brand-impersonation lures — keyword usage, character-level entropy, subdomain depth, and typosquat proximity to known brands.",
  },
  {
    icon: Network,
    title: "Infrastructure resolution",
    description:
      "The domain is resolved to its hosting IP, autonomous system, registrar, and nameservers, establishing the infrastructure footprint the URL actually depends on.",
  },
  {
    icon: GitBranch,
    title: "Relationship mapping",
    description:
      "Infrastructure attributes are compared against other domains to surface shared hosting, certificates, or registrars — the connective tissue that links disposable phishing domains to one another.",
  },
  {
    icon: ShieldCheck,
    title: "Evidence aggregation",
    description:
      "Individual semantic and infrastructure signals are combined into structured, weighted reasons, which together determine the overall risk score and verdict.",
  },
];

export default function ResearchPage() {
  return (
    <Container className="py-12">
      <div className="max-w-2xl">
        <p className="text-sm font-medium uppercase tracking-wide text-muted-foreground">Research</p>
        <h1 className="mt-2 text-2xl font-semibold tracking-tight text-foreground">
          How PhishScan investigates a URL
        </h1>
        <p className="mt-3 text-sm leading-relaxed text-muted-foreground">
          PhishScan treats a URL as more than a string to pattern-match — it is an entry point into a chain of
          infrastructure that can be inspected. The sections below describe the categories of analysis behind every
          investigation.
        </p>
      </div>

      <Divider className="my-8" />

      <div className="grid grid-cols-1 gap-6 sm:grid-cols-2">
        {PIPELINE_STAGES.map(({ icon: Icon, title, description }) => (
          <Card key={title} className="p-6">
            <SectionHeader title={title} icon={<Icon className="size-4" aria-hidden />} />
            <p className="mt-3 text-sm leading-relaxed text-muted-foreground">{description}</p>
          </Card>
        ))}
      </div>

      <Divider className="my-8" />

      <Card className="p-6">
        <SectionHeader
          title="Verdict, confidence, and coverage"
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
