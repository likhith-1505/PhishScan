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
 * the product's output before ever submitting a URL themselves. Generated
 * through the same `generateMockInvestigation` used by the live workflow —
 * nothing here is hand-authored copy pretending to be a result.
 */
export function ExampleInvestigationSection() {
  const investigation = generateMockInvestigation(PHISHING_EXAMPLE_URL);
  const topFindings = investigation.findings.slice(0, 2);

  return (
    <section>
      <Container className="py-16 sm:py-20">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <p className="text-xs font-semibold tracking-[0.2em] text-muted-foreground uppercase">
              Example investigation
            </p>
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

        <div className="mt-8 grid grid-cols-1 gap-6 lg:grid-cols-[minmax(0,26rem)_1fr]">
          <div className="space-y-6">
            <div>
              <p className="text-xs font-medium tracking-wide text-muted-foreground uppercase">Target</p>
              <p className="mt-1 font-mono text-sm text-foreground">{investigation.domain}</p>
              <div className="mt-3">
                <VerdictBadge riskCategory={investigation.riskCategory} classification={investigation.classification} />
              </div>
            </div>

            <dl className="grid grid-cols-2 gap-4 border-y border-border py-5">
              <div>
                <dt className="text-xs font-medium tracking-wide text-muted-foreground uppercase">Risk score</dt>
                <dd className="mt-1 text-2xl font-semibold tabular-nums text-foreground">
                  {Math.round(investigation.riskScore)}
                  <span className="text-sm font-normal text-muted-foreground">/100</span>
                </dd>
              </div>
              <div>
                <dt className="text-xs font-medium tracking-wide text-muted-foreground uppercase">Findings</dt>
                <dd className="mt-1 text-2xl font-semibold tabular-nums text-foreground">
                  {investigation.findings.length}
                </dd>
              </div>
              <div>
                <dt className="text-xs font-medium tracking-wide text-muted-foreground uppercase">
                  Related domains
                </dt>
                <dd className="mt-1 text-2xl font-semibold tabular-nums text-foreground">
                  {investigation.relatedDomainsTotal}
                </dd>
              </div>
              <div>
                <dt className="text-xs font-medium tracking-wide text-muted-foreground uppercase">
                  Suspicious neighbours
                </dt>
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

          <div className="rounded-xl border border-border bg-card p-4 sm:p-5">
            <p className="text-xs font-medium tracking-wide text-muted-foreground uppercase">Infrastructure graph</p>
            <InfrastructureGraphCanvas graph={investigation.infrastructureGraph} className="mt-3 h-[28rem]" />
          </div>
        </div>
      </Container>
    </section>
  );
}
