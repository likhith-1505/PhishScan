"use client";

import { useRouter } from "next/navigation";
import { FileText } from "lucide-react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { SectionHeader } from "@/components/common/section-header";
import { InlineSpinner } from "@/components/common/loading-state";
import { ErrorState } from "@/components/common/error-state";
import { useGenerateReport } from "@/hooks/use-investigation";

interface ReportPanelProps {
  investigationId: string;
  domain: string;
}

/**
 * Lets the user generate a security assessment report for a completed
 * investigation. Generation is a single, synchronous request — there is no
 * real per-stage backend progress to report, so the pending state is a
 * plain activity indicator rather than a fabricated checklist (contrast
 * with `InvestigationLoading`, whose stages are paced against a real,
 * known mock-service delay). On success, the user lands on the report's
 * own preview page at `/reports/[reportId]`.
 */
export function ReportPanel({ investigationId, domain }: ReportPanelProps) {
  const router = useRouter();
  const { mutate, isPending, isError, error, reset } = useGenerateReport();

  function handleGenerate() {
    mutate(investigationId, {
      onSuccess: (report) => router.push(`/reports/${report.metadata.reportId}`),
    });
  }

  return (
    <Card className="p-6">
      <SectionHeader
        title="Security assessment report"
        description="Generate a professional, auditable report summarizing this investigation."
        icon={<FileText className="size-4" aria-hidden />}
      />

      <div className="mt-4">
        {isError ? (
          <ErrorState
            title="Report generation failed"
            description={error instanceof Error ? error.message : "Something went wrong while generating the report."}
            onRetry={() => {
              reset();
              handleGenerate();
            }}
          />
        ) : (
          <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
            <dl className="flex flex-wrap gap-x-8 gap-y-2">
              <div>
                <dt className="text-metadata">Report type</dt>
                <dd className="text-sm text-foreground">Security Investigation</dd>
              </div>
              <div>
                <dt className="text-metadata">Format</dt>
                <dd className="text-sm text-foreground">PDF</dd>
              </div>
              <div>
                <dt className="text-metadata">Target</dt>
                <dd className="text-technical text-sm">{domain}</dd>
              </div>
            </dl>
            <Button onClick={handleGenerate} disabled={isPending} className="gap-1.5 sm:shrink-0">
              {isPending ? <InlineSpinner /> : <FileText className="size-3.5" aria-hidden />}
              {isPending ? "Generating report…" : "Generate report"}
            </Button>
          </div>
        )}
      </div>
    </Card>
  );
}
