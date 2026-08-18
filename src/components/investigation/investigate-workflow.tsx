"use client";

import { useEffect, useRef } from "react";
import { motion } from "framer-motion";
import { useRouter, useSearchParams } from "next/navigation";
import { Container } from "@/components/layout/container";
import { UrlInputForm } from "@/components/investigation/url-input-form";
import { InvestigationWorkspace } from "@/components/investigation/investigation-workspace";
import { InvestigationHeader } from "@/components/investigation/investigation-header";
import { EvidenceSection } from "@/components/investigation/evidence-section";
import { FindingList } from "@/components/investigation/finding-list";
import { InfrastructureGraph } from "@/components/investigation/infrastructure-graph";
import { ReasonsList } from "@/components/investigation/reasons-list";
import { SemanticAnalysisCard } from "@/components/investigation/semantic-analysis-card";
import { ModelEvidence } from "@/components/investigation/signal-comparison";
import { TechnicalAnalysis } from "@/components/investigation/technical-analysis";
import { InvestigationActions } from "@/components/investigation/investigation-actions";
import { ReportPanel } from "@/components/investigation/report-panel";
import { InvestigationLoading } from "@/components/investigation/investigation-loading";
import { InvestigationError } from "@/components/investigation/investigation-error";
import { PartialEvidenceNotice } from "@/components/investigation/partial-evidence-notice";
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

  if (!hasStarted) {
    return (
      <Container className="py-8">
        <InvestigationWorkspace onSubmit={handleSubmit} isLoading={isPending} />
      </Container>
    );
  }

  return (
    <Container className="py-8">
      <UrlInputForm
        onSubmit={handleSubmit}
        isLoading={isPending}
        defaultValue={urlParam ?? ""}
        variant="compact"
        className="mb-6 max-w-xl"
      />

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
        >
          <InvestigationHeader investigation={investigation} reportSectionId={REPORT_SECTION_ID} />

          <PartialEvidenceNotice evidenceCoverage={investigation.evidenceCoverage} />

          <EvidenceSection investigation={investigation} />

          <div className="mt-5 grid grid-cols-1 items-start gap-5 lg:grid-cols-[20rem_1fr] xl:grid-cols-[22rem_1fr]">
            <FindingList findings={investigation.findings} />
            <InfrastructureGraph
              graph={investigation.infrastructureGraph}
              canvasHeightClassName="h-[44rem]"
              relatedDomainsTotal={investigation.relatedDomainsTotal}
              suspiciousNeighborsCount={investigation.suspiciousNeighborsCount}
            />
          </div>

          <div className="mt-5 grid grid-cols-1 items-start gap-5 lg:grid-cols-2">
            <ReasonsList reasons={investigation.reasons} />
            <SemanticAnalysisCard score={investigation.semanticScore} signals={investigation.semanticSignals} />
          </div>

          <div className="mt-5 space-y-5">
            <ModelEvidence
              semanticScore={investigation.semanticScore}
              graphSignal={investigation.graphSignal}
              graphContextStrength={investigation.graphContextStrength}
              graph={investigation.infrastructureGraph}
              relatedDomainCount={investigation.relatedDomains.length}
              isMock={investigation.isMock}
            />

            <TechnicalAnalysis investigation={investigation} />

            <InvestigationActions reportSectionId={REPORT_SECTION_ID} />

            <div id={REPORT_SECTION_ID}>
              <ReportPanel investigationId={investigation.id} domain={investigation.domain} />
            </div>
          </div>
        </motion.div>
      ) : null}
    </Container>
  );
}
