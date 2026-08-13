"use client";

import { useEffect, useRef } from "react";
import { motion } from "framer-motion";
import { useRouter, useSearchParams } from "next/navigation";
import { Container } from "@/components/layout/container";
import { UrlInputForm } from "@/components/investigation/url-input-form";
import { InvestigationHeader } from "@/components/investigation/investigation-header";
import { EvidenceSection } from "@/components/investigation/evidence-section";
import { FindingList } from "@/components/investigation/finding-list";
import { ReasonsList } from "@/components/investigation/reasons-list";
import { SemanticAnalysisCard } from "@/components/investigation/semantic-analysis-card";
import { SignalComparison } from "@/components/investigation/signal-comparison";
import { GraphContextCard } from "@/components/investigation/graph-context-card";
import { TechnicalAnalysis } from "@/components/investigation/technical-analysis";
import { InvestigationActions } from "@/components/investigation/investigation-actions";
import { ReportPanel } from "@/components/investigation/report-panel";
import { InvestigationLoading } from "@/components/investigation/investigation-loading";
import { InvestigationError } from "@/components/investigation/investigation-error";
import { EmptyState } from "@/components/common/empty-state";
import { useInvestigateUrl } from "@/hooks/use-investigation";
import { extractHostnameGuess } from "@/lib/url";

const REPORT_SECTION_ID = "security-assessment-report";

/** Orchestrates the full investigate workflow: input, in-flight state, and results. */
export function InvestigateWorkflow() {
  const searchParams = useSearchParams();
  const router = useRouter();
  const { mutate, data: investigation, isPending, isError, error, reset } = useInvestigateUrl();
  const submittedUrl = useRef<string | null>(null);

  const urlParam = searchParams.get("url");
  const hasStarted = isPending || isError || Boolean(investigation);

  useEffect(() => {
    if (urlParam && submittedUrl.current !== urlParam) {
      submittedUrl.current = urlParam;
      mutate(urlParam);
    }
  }, [urlParam, mutate]);

  function handleSubmit(url: string) {
    submittedUrl.current = url;
    router.push(`/investigate?url=${encodeURIComponent(url)}`, { scroll: false });
    mutate(url);
  }

  function handleRetry() {
    reset();
    if (urlParam) mutate(urlParam);
  }

  return (
    <Container className="py-8">
      {hasStarted ? (
        <UrlInputForm
          onSubmit={handleSubmit}
          isLoading={isPending}
          defaultValue={urlParam ?? ""}
          variant="compact"
          className="mb-6 max-w-xl"
        />
      ) : (
        <div className="mb-8 max-w-2xl">
          <h1 className="text-xl font-semibold tracking-tight text-foreground">Investigate a URL</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Submit a URL to analyze its semantics, infrastructure, and supporting evidence.
          </p>
          <UrlInputForm onSubmit={handleSubmit} isLoading={isPending} variant="compact" className="mt-4" />
        </div>
      )}

      {isPending ? (
        <InvestigationLoading domain={urlParam ? extractHostnameGuess(urlParam) : undefined} />
      ) : isError ? (
        <InvestigationError
          variant="failed"
          description={error instanceof Error ? error.message : undefined}
          onRetry={handleRetry}
        />
      ) : investigation ? (
        <motion.div
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.3, ease: "easeOut" }}
          className="space-y-5"
        >
          <InvestigationHeader investigation={investigation} />

          <EvidenceSection investigation={investigation} />

          <FindingList findings={investigation.findings} />

          <GraphContextCard
            graph={investigation.infrastructureGraph}
            graphSignal={investigation.graphSignal}
            graphContextStrength={investigation.graphContextStrength}
            relatedDomainsTotal={investigation.relatedDomainsTotal}
            suspiciousNeighborsCount={investigation.suspiciousNeighborsCount}
          />

          <ReasonsList reasons={investigation.reasons} />

          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            <SemanticAnalysisCard score={investigation.semanticScore} signals={investigation.semanticSignals} />
            <SignalComparison
              semanticScore={investigation.semanticScore}
              graphSignal={investigation.graphSignal}
              graphContextStrength={investigation.graphContextStrength}
            />
          </div>

          <TechnicalAnalysis investigation={investigation} />

          <InvestigationActions reportSectionId={REPORT_SECTION_ID} />

          <div id={REPORT_SECTION_ID}>
            <ReportPanel investigationId={investigation.id} domain={investigation.domain} />
          </div>
        </motion.div>
      ) : (
        <EmptyState
          title="No investigation yet"
          description="Paste a URL above to see its verdict, evidence, and infrastructure relationships."
        />
      )}
    </Container>
  );
}
