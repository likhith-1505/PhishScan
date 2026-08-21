import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { investigationService } from "@/services/investigation-service.instance";

/**
 * Submits a URL for investigation. Components should call this rather than
 * importing `investigationService` directly, so query caching/invalidation
 * stays centralized. Invalidates the history list so a freshly-submitted
 * investigation shows up there without a manual refetch.
 */
export function useInvestigateUrl() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (url: string) => investigationService.investigate(url),
    onSuccess: (result) => {
      queryClient.setQueryData(["investigation", result.id], result);
      void queryClient.invalidateQueries({ queryKey: ["investigations"] });
    },
  });
}

/** Fetches a previously completed investigation by id — does not start a new investigation. */
export function useInvestigation(id: string | undefined) {
  return useQuery({
    queryKey: ["investigation", id],
    queryFn: () => investigationService.getInvestigation(id as string),
    enabled: Boolean(id),
  });
}

/** Investigation history, most recent first — the compact list shape. */
export function useInvestigationsList() {
  return useQuery({
    queryKey: ["investigations"],
    queryFn: () => investigationService.listInvestigations(),
  });
}

/**
 * Deterministically diffs two completed investigations of the same target.
 * `enabled` requires both ids so this never fires with a half-picked pair.
 */
export function useCompareInvestigations(investigationId: string | undefined, otherId: string | undefined) {
  return useQuery({
    queryKey: ["investigation-comparison", investigationId, otherId],
    queryFn: () => investigationService.compareInvestigations(investigationId as string, otherId as string),
    enabled: Boolean(investigationId) && Boolean(otherId),
    retry: false,
  });
}

/**
 * Generates a security assessment report for a completed investigation.
 * Invalidates the reports list — without this, `ReportTab`'s "already
 * generated?" check (a separate `useReportsList` read) kept whatever it
 * had cached from before generation, so a freshly generated report could
 * show its own success confirmation right next to a stale "No report
 * generated" empty state from the same tab.
 */
export function useGenerateReport() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (investigationId: string) => investigationService.generateReport(investigationId),
    onSuccess: (report) => {
      queryClient.setQueryData(["report", report.metadata.reportId], report);
      void queryClient.invalidateQueries({ queryKey: ["reports"] });
    },
  });
}

/** Fetches a previously generated report by id — what the report preview page renders. */
export function useReport(reportId: string | undefined) {
  return useQuery({
    queryKey: ["report", reportId],
    queryFn: () => investigationService.getReport(reportId as string),
    enabled: Boolean(reportId),
  });
}

/** Lists previously generated reports, most recent first — the Reports library. */
export function useReportsList() {
  return useQuery({
    queryKey: ["reports"],
    queryFn: () => investigationService.listReports(),
  });
}

/** Downloads a report's PDF (or, in mock mode, its plain-text equivalent) and saves it via the browser. */
export function useDownloadReport() {
  return useMutation({
    mutationFn: async (reportId: string) => {
      const { blob, filename } = await investigationService.downloadReport(reportId);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = filename;
      link.click();
      URL.revokeObjectURL(url);
    },
  });
}
