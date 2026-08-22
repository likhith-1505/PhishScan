"use client";

import { useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { CheckCircle2, Eye, FileText } from "lucide-react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { SectionHeader } from "@/components/common/section-header";
import { InlineSpinner } from "@/components/common/loading-state";
import { ErrorState } from "@/components/common/error-state";
import { useGenerateReport } from "@/hooks/use-investigation";
import { usePreferences } from "@/hooks/use-preferences";
import { useRegisterCommands } from "@/hooks/use-command-registry";
import { SecurityReport } from "@/types/investigation";

interface ReportPanelProps {
  investigationId: string;
  domain: string;
}

/**
 * Lets the user generate a security assessment report for a completed
 * investigation. Generation is a single, synchronous request — there is no
 * real per-stage backend progress to report, so the pending state is a
 * plain activity indicator rather than a fabricated checklist. Same
 * discipline `InvestigationLoading` follows for the investigation itself.
 *
 * What happens on success is Settings → Reports' "After generating a
 * report" preference: either navigate straight to the report's own preview
 * page at `/reports/[reportId]` (the long-standing default), or stay right
 * here with a "View report" affordance — a real behavior difference, not a
 * cosmetic one.
 */
export function ReportPanel({ investigationId, domain }: ReportPanelProps) {
  const router = useRouter();
  const { preferences } = usePreferences();
  const { mutate, isPending, isError, error, reset } = useGenerateReport();
  const [generated, setGenerated] = useState<SecurityReport | null>(null);

  function handleGenerate() {
    setGenerated(null);
    mutate(investigationId, {
      onSuccess: (report) => {
        if (preferences.reports.postGenerationBehavior === "stay") {
          setGenerated(report);
        } else {
          router.push(`/reports/${report.metadata.reportId}`);
        }
      },
    });
  }

  // "G" generates (never while one's already in flight — no accidental
  // double-generation) and "V" views the just-generated report once the
  // "stay in investigation" preference actually left one to view. Once
  // ReportTab's own reports-list query catches up (see
  // `use-investigation.ts`'s `useGenerateReport`), it switches to its
  // "already generated" branch and takes over View/Download itself — see
  // that file's own registered commands.
  const commands = useMemo(
    () => [
      ...(isPending
        ? []
        : [
            {
              id: "generate-report",
              label: generated ? "Regenerate report" : "Generate report",
              group: "Reports",
              shortcut: "G",
              keywords: ["pdf", "generate"],
              run: handleGenerate,
            },
          ]),
      ...(generated
        ? [
            {
              id: "view-report",
              label: "View report",
              group: "Reports",
              shortcut: "V",
              keywords: ["preview", "open"],
              run: () => router.push(`/reports/${generated.metadata.reportId}`),
            },
          ]
        : []),
    ],
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [isPending, generated, investigationId],
  );
  useRegisterCommands("report-panel", commands);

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
          <div className="flex flex-col gap-4">
            {generated ? (
              <p className="inline-flex items-center gap-1.5 text-sm font-medium text-emerald-600 dark:text-emerald-400">
                <CheckCircle2 className="size-3.5 shrink-0" aria-hidden />
                Report generated · {generated.metadata.reportId}
              </p>
            ) : null}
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
              <div className="flex items-center gap-2 sm:shrink-0">
                {generated ? (
                  <Button asChild variant="outline" size="default" className="gap-1.5" title="View report (V)">
                    <Link href={`/reports/${generated.metadata.reportId}`}>
                      <Eye className="size-3.5" aria-hidden />
                      View report
                    </Link>
                  </Button>
                ) : null}
                <Button onClick={handleGenerate} disabled={isPending} className="gap-1.5" title="Generate report (G)">
                  {isPending ? <InlineSpinner /> : <FileText className="size-3.5" aria-hidden />}
                  {isPending ? "Generating report…" : generated ? "Regenerate report" : "Generate report"}
                </Button>
              </div>
            </div>
          </div>
        )}
      </div>
    </Card>
  );
}
