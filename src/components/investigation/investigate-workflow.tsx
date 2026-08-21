"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { motion } from "framer-motion";
import { useRouter, useSearchParams } from "next/navigation";
import { Container } from "@/components/layout/container";
import { UrlInputForm } from "@/components/investigation/url-input-form";
import { InvestigationWorkspace } from "@/components/investigation/investigation-workspace";
import { InvestigationHeader } from "@/components/investigation/investigation-header";
import { INVESTIGATION_TABS, InvestigationTabBar, InvestigationTab } from "@/components/investigation/investigation-tabs";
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
import { ConfirmDialog, useConfirmDialog } from "@/components/common/confirm-dialog";
import { useInvestigateUrl, useInvestigation } from "@/hooks/use-investigation";
import { usePreferences } from "@/hooks/use-preferences";
import { useRegisterCommands } from "@/hooks/use-command-registry";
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
 * - `?tab=<tab>` — which workspace tab is active, kept in sync with the URL
 *   (via `history.replaceState`, not `pushState` — a tab click shouldn't
 *   spam the back button) so refreshing, sharing, or bookmarking a link
 *   lands back on the same tab rather than silently resetting to Overview.
 */
function isInvestigationTab(value: string | null): value is InvestigationTab {
  return value !== null && (INVESTIGATION_TABS as readonly string[]).includes(value);
}

export function InvestigateWorkflow() {
  const searchParams = useSearchParams();
  const router = useRouter();
  const { preferences } = usePreferences();
  const { mutate, data: submittedResult, isPending, isError, error, reset } = useInvestigateUrl();
  const submittedUrl = useRef<string | null>(null);
  const tabParam = searchParams.get("tab");
  const [activeTab, setActiveTabState] = useState<InvestigationTab>(() =>
    isInvestigationTab(tabParam) ? tabParam : preferences.investigation.postInvestigationTab,
  );
  const [focusRequest, setFocusRequest] = useState<GraphFocusRequest | null>(null);
  const focusRequestSequence = useRef(0);
  const reinvestigateDialog = useConfirmDialog();

  const urlParam = searchParams.get("url");
  const idParam = searchParams.get("id");

  /** Changes the active tab AND keeps `?tab=` in sync — the one path every tab switch should go through. */
  function setActiveTab(tab: InvestigationTab) {
    setActiveTabState(tab);
    const params = new URLSearchParams(searchParams.toString());
    if (tab === "overview") params.delete("tab");
    else params.set("tab", tab);
    const query = params.toString();
    router.replace(`/investigate${query ? `?${query}` : ""}`, { scroll: false });
  }

  // Switching between investigations (a new URL, or opening a different
  // history item) should land back on Overview, not wherever the previous
  // investigation's tab happened to be. Reset *during render* by comparing
  // against the previous key — React's documented pattern for "adjusting
  // state when a prop changes" — rather than a `useEffect` (which would
  // cause an extra render and trip the set-state-in-effect lint rule).
  // Local state only here (never `setActiveTab`'s URL-replacing wrapper):
  // the navigation to a new `id`/`url` has already just happened, so
  // replacing the URL again here would race with it.
  const investigationKey = idParam ?? urlParam ?? null;
  const [lastKey, setLastKey] = useState(investigationKey);
  if (investigationKey !== lastKey) {
    setLastKey(investigationKey);
    setActiveTabState(preferences.investigation.postInvestigationTab);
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

  // A submission in flight has no id yet — the investigation pipeline is a
  // single synchronous request, not a resumable background job (see
  // backend/README.md's "What this build deliberately does not do"), so
  // closing the tab or navigating away mid-request loses it outright, with
  // no history entry to recover from. Warn before that happens; once
  // `isPending` clears (success or failure), there's nothing left to lose.
  useEffect(() => {
    if (!isPending) return;
    function handleBeforeUnload(event: BeforeUnloadEvent) {
      event.preventDefault();
      // Legacy browsers require a truthy `returnValue` to show the prompt;
      // the actual message is always the browser's own generic text.
      event.returnValue = "";
    }
    window.addEventListener("beforeunload", handleBeforeUnload);
    return () => window.removeEventListener("beforeunload", handleBeforeUnload);
  }, [isPending]);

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
    if (preferences.investigation.reinvestigationBehavior === "confirm") {
      reinvestigateDialog.requestConfirm();
      return;
    }
    handleSubmit(investigation.url);
  }

  // "Focus graph" and "Generate report" (Settings → General's keyboard
  // shortcuts, and the command palette) are only ever available while an
  // investigation is actually open — registering them here, gated on
  // `investigation`, is what makes the `g`/`r` shortcuts silently do
  // nothing everywhere else (see `global-shortcuts.tsx`) without a second,
  // separate "is this route active" check. Both mirror exactly what the
  // header's own buttons already do — switch tabs, never a hidden extra
  // action — see `InvestigationHeader`'s `onGenerateReport`.
  const workflowCommands = useMemo(
    () =>
      investigation
        ? [
            {
              id: "focus-graph",
              label: "Focus graph",
              group: "Investigate",
              shortcut: "G",
              keywords: ["infrastructure", "graph"],
              run: () => setActiveTab("infrastructure"),
            },
            {
              id: "generate-report",
              label: "Generate report",
              group: "Investigate",
              shortcut: "R",
              keywords: ["report", "pdf"],
              run: () => setActiveTab("report"),
            },
          ]
        : [],
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [investigation],
  );
  useRegisterCommands("investigate-workflow", workflowCommands);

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
            // Hidden once the Report tab is already active — clicking it
            // there would just re-select the tab you're already looking
            // at. A genuine QOL fix found during this milestone's audit,
            // not a new feature.
            onGenerateReport={activeTab === "report" ? undefined : () => setActiveTab("report")}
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
                  canvasHeightClassName="h-[28rem] sm:h-[34rem] lg:h-[46rem]"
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

      {investigation ? (
        <ConfirmDialog
          open={reinvestigateDialog.open}
          onOpenChange={reinvestigateDialog.onOpenChange}
          title="Re-investigate this target?"
          description={`This starts a brand-new investigation of ${investigation.url} with a new investigation id. The current investigation is kept — it isn't overwritten or removed.`}
          confirmLabel="Re-investigate"
          onConfirm={() => handleSubmit(investigation.url)}
        />
      ) : null}
    </Container>
  );
}
