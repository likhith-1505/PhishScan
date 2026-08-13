"use client";

import { Download, FileText } from "lucide-react";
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

/** Lets the user generate and download a security assessment report for a completed investigation. */
export function ReportPanel({ investigationId, domain }: ReportPanelProps) {
  const { mutate, data: report, isPending, isError, reset } = useGenerateReport();

  function handleDownload() {
    if (!report) return;
    const blob = new Blob([report.markdown], { type: "text/markdown" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `phishscan-report-${domain}.md`;
    link.click();
    URL.revokeObjectURL(url);
  }

  return (
    <Card className="p-6">
      <SectionHeader
        title="Security assessment report"
        description="Generate a shareable report summarizing this investigation."
        icon={<FileText className="size-4" aria-hidden />}
        action={
          report ? (
            <Button size="sm" variant="outline" onClick={handleDownload} className="gap-1.5">
              <Download className="size-3.5" aria-hidden />
              Download
            </Button>
          ) : (
            <Button size="sm" onClick={() => mutate(investigationId)} disabled={isPending} className="gap-1.5">
              {isPending ? <InlineSpinner /> : <FileText className="size-3.5" aria-hidden />}
              {isPending ? "Generating…" : "Generate report"}
            </Button>
          )
        }
      />

      <div className="mt-4">
        {isError ? (
          <ErrorState
            title="Report generation failed"
            description="Something went wrong while generating the report."
            onRetry={() => {
              reset();
              mutate(investigationId);
            }}
          />
        ) : report ? (
          <pre className="max-h-96 overflow-auto rounded-md border border-border bg-muted/40 p-4 font-mono text-xs leading-relaxed whitespace-pre-wrap text-foreground">
            {report.markdown}
          </pre>
        ) : (
          <p className="text-sm text-muted-foreground">
            The report includes the verdict, risk score, structured reasons, and evidence signals gathered during this
            investigation.
          </p>
        )}
      </div>
    </Card>
  );
}
