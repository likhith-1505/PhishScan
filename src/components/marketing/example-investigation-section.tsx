import Link from "next/link";
import { ArrowRight } from "lucide-react";
import { Container } from "@/components/layout/container";
import { Button } from "@/components/ui/button";
import { VerdictBadge } from "@/components/investigation/verdict-badge";
import { InfrastructureGraphCanvas } from "@/components/investigation/infrastructure-graph";
import { FindingCard } from "@/components/investigation/finding-card";
import { generateMockInvestigation, PHISHING_EXAMPLE_URL } from "@/mocks/investigations";

/**
 * A real (mock) investigation, rendered statically, so a visitor understands
 * the product's output before ever submitting a URL themselves. Framed as a
 * cropped slice of the actual application (a title strip + read-only note)
 * rather than an editorial marketing card, and generated through the same
 * `generateMockInvestigation` used by the live workflow — nothing here is
 * hand-authored copy pretending to be a result.
 */
export function ExampleInvestigationSection() {
  const investigation = generateMockInvestigation(PHISHING_EXAMPLE_URL);
  const topFindings = investigation.findings.slice(0, 2);

  return (
    <section>
      <Container className="py-14 sm:py-16">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <p className="text-eyebrow">Example investigation</p>
            <h2 className="mt-3 text-2xl font-semibold tracking-tight text-foreground sm:text-3xl">
              What an investigation looks like
            </h2>
          </div>
          <Button asChild variant="outline" size="sm" className="gap-1.5">
            <Link href={`/investigate?url=${encodeURIComponent(PHISHING_EXAMPLE_URL)}`}>
              Run this investigation
              <ArrowRight className="size-3.5" aria-hidden />
            </Link>
          </Button>
        </div>

        <div className="mt-6 overflow-hidden rounded-md border border-border">
          <div className="flex items-center justify-between border-b border-border bg-surface-2/70 px-4 py-2.5">
            <div className="flex items-center gap-2">
              <span className="flex gap-1" aria-hidden>
                <span className="size-1.5 rounded-full bg-muted-foreground/30" />
                <span className="size-1.5 rounded-full bg-muted-foreground/30" />
                <span className="size-1.5 rounded-full bg-muted-foreground/30" />
              </span>
              <span className="text-metadata">Investigation result — read-only preview</span>
            </div>
            <span className="text-technical text-xs text-muted-foreground">{investigation.id}</span>
          </div>

          <div className="grid grid-cols-1 gap-px bg-border lg:grid-cols-[minmax(0,26rem)_1fr]">
            <div className="space-y-5 bg-card p-5">
              <div>
                <p className="text-metadata">Target</p>
                <p className="text-technical mt-1">{investigation.domain}</p>
                <div className="mt-3">
                  <VerdictBadge riskCategory={investigation.riskCategory} classification={investigation.classification} />
                </div>
              </div>

              <dl className="grid grid-cols-2 gap-4 border-y border-border py-4">
                <div>
                  <dt className="text-metadata">Risk score</dt>
                  <dd className="mt-1 text-2xl font-semibold tabular-nums text-foreground">
                    {Math.round(investigation.riskScore)}
                    <span className="text-sm font-normal text-muted-foreground">/100</span>
                  </dd>
                </div>
                <div>
                  <dt className="text-metadata">Findings</dt>
                  <dd className="mt-1 text-2xl font-semibold tabular-nums text-foreground">
                    {investigation.findings.length}
                  </dd>
                </div>
                <div>
                  <dt className="text-metadata">Related domains</dt>
                  <dd className="mt-1 text-2xl font-semibold tabular-nums text-foreground">
                    {investigation.relatedDomainsTotal}
                  </dd>
                </div>
                <div>
                  <dt className="text-metadata">Suspicious neighbours</dt>
                  <dd className="mt-1 text-2xl font-semibold tabular-nums text-foreground">
                    {investigation.suspiciousNeighborsCount}
                  </dd>
                </div>
              </dl>

              <div className="space-y-3">
                {topFindings.map((finding) => (
                  <FindingCard key={finding.id} finding={finding} />
                ))}
              </div>
            </div>

            <div className="bg-card p-4 sm:p-5">
              <p className="text-metadata">Infrastructure graph</p>
              <InfrastructureGraphCanvas graph={investigation.infrastructureGraph} className="mt-3 h-[30rem]" />
            </div>
          </div>
        </div>
      </Container>
    </section>
  );
}
