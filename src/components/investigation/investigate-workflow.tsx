"use client";

import { useEffect, useRef, useState } from "react";
import { motion } from "framer-motion";
import { useRouter, useSearchParams } from "next/navigation";
import { Container } from "@/components/layout/container";
import { UrlInputForm } from "@/components/investigation/url-input-form";
import { InvestigationWorkspace } from "@/components/investigation/investigation-workspace";
import { InvestigationHeader } from "@/components/investigation/investigation-header";
import { InvestigationTabBar, InvestigationTab } from "@/components/investigation/investigation-tabs";
import { OverviewTab } from "@/components/investigation/overview-tab";
import { FindingList } from "@/components/investigation/finding-list";
import { InfrastructureGraph, GraphFocusRequest } from "@/components/investigation/infrastructure-graph";
import { EvidenceNavigationTarget } from "@/components/investigation/evidence-list";
import { EvidenceTab } from "@/components/investigation/evidence-tab";
import { AssessmentTab } from "@/components/investigation/assessment-tab";
import { ReportTab } from "@/components/investigation/report-tab";
import { InvestigationLoading } from "@/components/investigation/investigation-loading";
import { InvestigationError } from "@/components/investigation/investigation-error";
import { LoadingState } from "@/components/common/loading-state";
import { useInvestigateUrl, useInvestigation } from "@/hooks/use-investigation";
import { extractHostnameGuess } from "@/lib/url";
import { InvestigationResult } from "@/types/investigation";

/**
 * Orchestrates the full investigate workflow: input, history, in-flight
 * state, and the tabbed result workspace.
 *
 * The URL carries which mode we're in:
 * - `?url=<url>` — submit (or resume submitting) a NEW investigation.
 * - `?id=<id>` — reopen a PREVIOUSLY completed investigation by id. This
 *   only ever reads via `useInvestigation` (a query) — it never calls
 *   `mutate`, so opening a history item never re-runs the pipeline. See
 *   `handleReinvestigate` for the one deliberate exception: the user
 *   explicitly asking to re-investigate switches to `?url=` and always gets
 *   a brand-new investigation id.
 */
export function InvestigateWorkflow() {
  const searchParams = useSearchParams();
  const router = useRouter();
  const { mutate, data: submittedResult, isPending, isError, error, reset } = useInvestigateUrl();
  const submittedUrl = useRef<string | null>(null);
  const [activeTab, setActiveTab] = useState<InvestigationTab>("overview");
  const [focusRequest, setFocusRequest] = useState<GraphFocusRequest | null>(null);
  const focusRequestSequence = useRef(0);

  const urlParam = searchParams.get("url");
  const idParam = searchParams.get("id");

  // Switching between investigations (a new URL, or opening a different
  // history item) should land back on Overview, not wherever the previous
  // investigation's tab happened to be. Reset *during render* by comparing
  // against the previous key — React's documented pattern for "adjusting
  // state when a prop changes" — rather than a `useEffect` (which would
  // cause an extra render and trip the set-state-in-effect lint rule).
  const investigationKey = idParam ?? urlParam ?? null;
  const [lastKey, setLastKey] = useState(investigationKey);
  if (investigationKey !== lastKey) {
    setLastKey(investigationKey);
    setActiveTab("overview");
  }

  const { data: reopenedResult, isPending: isReopening } = useInvestigation(idParam ?? undefined);

  const investigation: InvestigationResult | undefined = idParam ? reopenedResult ?? undefined : submittedResult;
  const hasStarted = Boolean(idParam) || isPending || isError || Boolean(submittedResult);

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

  function handleReinvestigate() {
    if (!investigation) return;
    handleSubmit(investigation.url);
  }

  /**
   * §7 of the Evidence & Assessment Center: an evidence row's "View on
   * graph" action switches to Infrastructure and selects+focuses the
   * referenced entity — see infrastructure-graph.tsx's `GraphFocusRequest`.
   */
  function handleNavigateToEntity(target: EvidenceNavigationTarget) {
    focusRequestSequence.current += 1;
    setFocusRequest({ kind: target.kind, id: target.id, requestId: focusRequestSequence.current });
    setActiveTab("infrastructure");
  }

  if (idParam && isReopening) {
    return (
      <Container className="py-10">
        <LoadingState label="Reopening investigation…" />
      </Container>
    );
  }

  if (idParam && !reopenedResult) {
    return (
      <Container className="py-10">
        <InvestigationError variant="not_found" />
      </Container>
    );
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
      {!idParam ? (
        <UrlInputForm
          onSubmit={handleSubmit}
          isLoading={isPending}
          defaultValue={urlParam ?? ""}
          variant="compact"
          className="mb-6 max-w-xl"
        />
      ) : null}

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
          <InvestigationHeader
            investigation={investigation}
            onGenerateReport={() => setActiveTab("report")}
            onReinvestigate={handleReinvestigate}
            onCompare={() => router.push(`/investigate/compare?a=${encodeURIComponent(investigation.id)}`)}
          />

          <div className="mt-5">
            <InvestigationTabBar
              active={activeTab}
              onChange={setActiveTab}
              findingsCount={investigation.findings.length}
            />

            <div className="mt-5">
              {activeTab === "overview" ? (
                <OverviewTab
                  investigation={investigation}
                  onViewInfrastructure={() => setActiveTab("infrastructure")}
                  onViewFindings={() => setActiveTab("findings")}
                  onViewEvidence={() => setActiveTab("evidence")}
                  onViewAssessment={() => setActiveTab("assessment")}
                  onNavigateToEntity={handleNavigateToEntity}
                />
              ) : activeTab === "findings" ? (
                <FindingList
                  findings={investigation.findings}
                  graph={investigation.infrastructureGraph}
                  onNavigateToEntity={handleNavigateToEntity}
                />
              ) : activeTab === "infrastructure" ? (
                <InfrastructureGraph
                  graph={investigation.infrastructureGraph}
                  canvasHeightClassName="h-[46rem]"
                  relatedDomainsTotal={investigation.relatedDomainsTotal}
                  suspiciousNeighborsCount={investigation.suspiciousNeighborsCount}
                  focusRequest={focusRequest}
                  onFocusRequestHandled={() => setFocusRequest(null)}
                />
              ) : activeTab === "evidence" ? (
                <EvidenceTab investigation={investigation} onNavigateToEntity={handleNavigateToEntity} />
              ) : activeTab === "assessment" ? (
                <AssessmentTab investigation={investigation} />
              ) : (
                <ReportTab investigationId={investigation.id} domain={investigation.domain} />
              )}
            </div>
          </div>
        </motion.div>
      ) : null}
    </Container>
  );
}
