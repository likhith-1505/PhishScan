"use client";

import { use } from "react";
import Link from "next/link";
import { ChevronLeft, Download, ShieldHalf } from "lucide-react";
import { Container } from "@/components/layout/container";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { SectionHeader } from "@/components/common/section-header";
import { EmptyState } from "@/components/common/empty-state";
import { ErrorState } from "@/components/common/error-state";
import { LoadingState } from "@/components/common/loading-state";
import { CopyButton } from "@/components/common/copy-button";
import { VerdictBadge } from "@/components/investigation/verdict-badge";
import { RiskGauge } from "@/components/investigation/risk-gauge";
import { ConfidenceMeter } from "@/components/investigation/confidence-meter";
import { ModelStatusBadge } from "@/components/investigation/model-status-badge";
import { FindingCard } from "@/components/investigation/finding-card";
import { InfrastructureGraph } from "@/components/investigation/infrastructure-graph";
import { GRAPH_CONTEXT_DISPLAY } from "@/lib/risk";
import { formatDateTime, NOT_AVAILABLE } from "@/lib/format";
import { useReport, useDownloadReport } from "@/hooks/use-investigation";
import { ModelStatus, SEVERITY_ORDER } from "@/types/investigation";

interface ReportPreviewPageProps {
  params: Promise<{ reportId: string }>;
}

/**
 * The report preview route — `/reports/[reportId]`. Renders the same
 * structured `SecurityReport` the PDF is built from (see
 * `backend/src/services/report/pdf_renderer.py`): header, executive
 * summary, findings, infrastructure graph, technical evidence, sources,
 * and recommendation, so the preview and the downloaded PDF never
 * disagree about content — only about medium (interactive vs. paginated).
 */
export default function ReportPreviewPage({ params }: ReportPreviewPageProps) {
  const { reportId } = use(params);
  const { data: report, isPending, isError } = useReport(reportId);
  const { mutate: download, isPending: isDownloading } = useDownloadReport();

  if (isPending) {
    return (
      <Container className="py-10">
        <LoadingState label="Loading report…" />
      </Container>
    );
  }

  if (isError || !report) {
    return (
      <Container className="py-10">
        <ErrorState
          title="Report not found"
          description="This report doesn't exist, or is no longer available."
          action={
            <Button asChild variant="outline" size="sm">
              <Link href="/reports">Back to reports</Link>
            </Button>
          }
        />
      </Container>
    );
  }

  const sortedFindings = [...report.findings].sort(
    (a, b) => SEVERITY_ORDER.indexOf(b.severity) - SEVERITY_ORDER.indexOf(a.severity),
  );
  const graphContext = GRAPH_CONTEXT_DISPLAY[report.infrastructure.graphContext.strength];

  return (
    <Container className="py-10">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-6">
        <Link
          href={`/investigate?url=${encodeURIComponent(report.metadata.targetUrl)}`}
          className="inline-flex items-center gap-1 text-sm text-muted-foreground transition-colors hover:text-foreground"
        >
          <ChevronLeft className="size-4" aria-hidden />
          Back to investigation
        </Link>
        <Button onClick={() => download(reportId)} disabled={isDownloading} size="sm" className="gap-1.5">
          <Download className="size-3.5" aria-hidden />
          {isDownloading ? "Preparing download…" : "Download PDF"}
        </Button>
      </div>

      <div className="mt-5 grid grid-cols-1 gap-8 lg:grid-cols-[minmax(0,1fr)_auto]">
        <div className="space-y-3.5">
          <p className="text-eyebrow">Security Investigation Report</p>
          <div>
            <p className="flex items-center gap-1.5 text-technical text-sm break-all sm:text-base">
              {report.metadata.domain}
              <CopyButton value={report.metadata.domain} label="domain" />
            </p>
            <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1">
              <span className="flex items-center gap-1 text-technical text-xs text-muted-foreground">
                {report.metadata.reportId}
                <CopyButton value={report.metadata.reportId} label="report ID" />
              </span>
              <span className="text-muted-foreground/40" aria-hidden>
                ·
              </span>
              <span className="text-technical text-xs text-muted-foreground">
                {formatDateTime(report.metadata.generatedAt)}
              </span>
              <span className="text-muted-foreground/40" aria-hidden>
                ·
              </span>
              <span className="text-xs font-medium text-muted-foreground">{report.metadata.reportVersion}</span>
            </div>
          </div>
          <VerdictBadge riskCategory={report.metadata.verdict} classification={report.metadata.classification} />
          <p className="max-w-2xl text-sm leading-relaxed text-muted-foreground">{report.executiveSummary.narrative}</p>
        </div>

        <div className="flex items-center gap-6 lg:flex-col lg:items-end lg:border-l lg:border-border lg:pl-8">
          <RiskGauge score={report.assessment.riskScore} category={report.assessment.verdict} />
          <div className="min-w-0 flex-1 space-y-2.5 lg:w-[13rem] lg:flex-none">
            {report.assessment.modelConfidence !== undefined ? (
              <ConfidenceMeter label="Confidence" value={report.assessment.modelConfidence} />
            ) : null}
            <ConfidenceMeter label="Evidence coverage" value={report.assessment.evidenceCoverage} />
            <ModelStatusBadge isMock={report.assessment.modelStatus === ModelStatus.Experimental} />
          </div>
        </div>
      </div>

      <div className="mt-5 grid grid-cols-1 items-start gap-5 lg:grid-cols-[20rem_1fr]">
        <Card className="p-6">
          <SectionHeader
            title="Key findings"
            description={`${sortedFindings.length} finding(s), most severe first.`}
            icon={<ShieldHalf className="size-4" aria-hidden />}
          />
          <div className="mt-5 space-y-3">
            {sortedFindings.length === 0 ? (
              <EmptyState variant="inline" title="No findings" description="No findings were identified for this investigation." />
            ) : (
              sortedFindings.map((finding, index) => (
                <FindingCard key={finding.id} finding={finding} defaultExpanded={index === 0} />
              ))
            )}
          </div>
        </Card>
        <InfrastructureGraph
          graph={report.infrastructure.graph}
          canvasHeightClassName="h-[36rem]"
          relatedDomainsTotal={report.infrastructure.graphContext.relatedDomainCount}
        />
      </div>

      <Card className="mt-5 p-6">
        <SectionHeader title="Infrastructure analysis" description="What the investigation observed about the target's infrastructure." />
        <ul className="mt-4 space-y-1.5 text-sm text-foreground">
          {report.infrastructure.observations.map((observation, index) => (
            <li key={index} className="flex gap-2">
              <span aria-hidden className="text-muted-foreground">
                —
              </span>
              {observation}
            </li>
          ))}
        </ul>
      </Card>

      <Card className="mt-5 p-6">
        <SectionHeader title="Technical evidence" description="Raw registration, hosting, and certificate facts." />
        <div className="mt-4 grid grid-cols-1 gap-x-8 gap-y-5 sm:grid-cols-2">
          {report.technicalEvidence.map((section) => (
            <div key={section.heading}>
              <p className="text-metadata">{section.heading}</p>
              <dl className="mt-2 divide-y divide-border">
                {section.rows.map((row, index) => {
                  // Most values here are short technical tokens (domains, IPs,
                  // dates) that should read as telemetry — but a few (like the
                  // CT-evidence sentence) are full prose and must wrap on word
                  // boundaries, not `break-all` mid-word.
                  const isProse = Boolean(row.value) && row.value!.length > 40 && row.value!.includes(" ");
                  return (
                    <div key={index} className="flex items-start justify-between gap-4 py-1.5">
                      <dt className="shrink-0 text-xs text-muted-foreground">{row.label}</dt>
                      <dd
                        className={
                          !row.value
                            ? "text-right text-xs text-muted-foreground italic"
                            : isProse
                              ? "max-w-sm text-right text-xs leading-relaxed break-words text-foreground"
                              : "text-technical text-right text-xs break-all"
                        }
                      >
                        {row.value ?? NOT_AVAILABLE}
                      </dd>
                    </div>
                  );
                })}
              </dl>
            </div>
          ))}
        </div>
      </Card>

      <Card className="mt-5 p-6">
        <SectionHeader title="Evidence sources" description="Where the observations above came from." />
        <dl className="mt-4 divide-y divide-border">
          {report.evidenceSources.length === 0 ? (
            <EmptyState variant="inline" title="No external sources" description="No external evidence sources contributed to this investigation." />
          ) : (
            report.evidenceSources.map((entry) => (
              <div key={entry.source} className="flex items-start justify-between gap-4 py-2.5 first:pt-0">
                <dt className="text-technical text-sm">{entry.source}</dt>
                <dd className="max-w-md text-right text-sm text-muted-foreground">{entry.contribution}</dd>
              </div>
            ))
          )}
        </dl>
      </Card>

      <Card className="mt-5 p-6">
        <SectionHeader title="Graph context" />
        <div className="mt-4 grid grid-cols-2 gap-4 sm:grid-cols-4">
          <div>
            <p className="text-metadata">Context</p>
            <p className={`mt-1 text-lg font-semibold ${graphContext.textClassName}`}>{graphContext.label}</p>
          </div>
          <div>
            <p className="text-metadata">Nodes</p>
            <p className="text-technical mt-1 text-lg">{report.infrastructure.graphContext.nodeCount}</p>
          </div>
          <div>
            <p className="text-metadata">Edges</p>
            <p className="text-technical mt-1 text-lg">{report.infrastructure.graphContext.edgeCount}</p>
          </div>
          <div>
            <p className="text-metadata">Related domains</p>
            <p className="text-technical mt-1 text-lg">{report.infrastructure.graphContext.relatedDomainCount}</p>
          </div>
        </div>
        <p className="mt-4 text-xs text-muted-foreground">
          Graph context describes the amount of infrastructure evidence available to the investigation. It is not a
          confidence score. Limited graph context does not imply the target is safe.
        </p>
      </Card>

      <Card className="mt-5 border-brand/40 bg-brand/5 p-6">
        <SectionHeader title="Recommendation" />
        <p className="mt-3 text-sm leading-relaxed text-foreground">{report.recommendation}</p>
      </Card>

      <div className="mt-5 space-y-2 border-t border-border pt-5">
        <p className="text-metadata">Limitations</p>
        {report.disclaimers.map((disclaimer, index) => (
          <p key={index} className="text-xs leading-relaxed text-muted-foreground">
            {disclaimer}
          </p>
        ))}
      </div>
    </Container>
  );
}
