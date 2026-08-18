import { useMutation, useQuery } from "@tanstack/react-query";
import { investigationService } from "@/services/investigation-service.instance";

/**
 * Submits a URL for investigation. Components should call this rather than
 * importing `investigationService` directly, so query caching/invalidation
 * stays centralized.
 */
export function useInvestigateUrl() {
  return useMutation({
    mutationFn: (url: string) => investigationService.investigate(url),
  });
}

/** Fetches a previously completed investigation by id. */
export function useInvestigation(id: string | undefined) {
  return useQuery({
    queryKey: ["investigation", id],
    queryFn: () => investigationService.getInvestigation(id as string),
    enabled: Boolean(id),
  });
}

/** Generates a security assessment report for a completed investigation. */
export function useGenerateReport() {
  return useMutation({
    mutationFn: (investigationId: string) => investigationService.generateReport(investigationId),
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
