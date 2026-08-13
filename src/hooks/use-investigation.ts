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
