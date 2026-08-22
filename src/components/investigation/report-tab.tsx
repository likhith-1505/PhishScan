"use client";

import { useMemo } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Eye, FileText } from "lucide-react";
import { Card } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { SectionHeader } from "@/components/common/section-header";
import { EmptyState } from "@/components/common/empty-state";
import { InlineSpinner } from "@/components/common/loading-state";
import { CopyButton } from "@/components/common/copy-button";
import { ReportPanel } from "@/components/investigation/report-panel";
import { useDownloadReport, useReportsList } from "@/hooks/use-investigation";
import { useRegisterCommands } from "@/hooks/use-command-registry";
import { formatDateTime } from "@/lib/format";

interface ReportTabProps {
  investigationId: string;
  domain: string;
}

/**
 * If a report already exists for this investigation, show its status
 * instead of the generation control — report-building logic itself lives
 * only in `ReportPanel`/`ReportBuilder`, never duplicated here.
 */
export function ReportTab({ investigationId, domain }: ReportTabProps) {
  const router = useRouter();
  const { data: reports, isPending } = useReportsList();
  const { mutate: download, isPending: isDownloading } = useDownloadReport();
  const existing = reports?.find((r) => r.investigationId === investigationId);

  // "V"/"D" — only once a report genuinely already exists for this
  // investigation (see `ReportPanel` for the "just generated" version of
  // these same two commands, before this list has caught up).
  const commands = useMemo(
    () =>
      existing
        ? [
            {
              id: "view-report",
              label: "View report",
              group: "Reports",
              shortcut: "V",
              keywords: ["preview", "open"],
              run: () => router.push(`/reports/${existing.reportId}`),
            },
            {
              id: "download-report",
              label: "Download report",
              group: "Reports",
              shortcut: "D",
              keywords: ["pdf", "save"],
              run: () => download(existing.reportId),
            },
          ]
        : [],
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [existing?.reportId],
  );
  useRegisterCommands("report-tab", commands);

  if (isPending) {
    return (
      <Card className="flex items-center gap-2 p-6 text-sm text-muted-foreground">
        <InlineSpinner /> Checking for an existing report…
      </Card>
    );
  }

  if (!existing) {
    return (
      <div className="space-y-5">
        <Card className="p-6">
          <SectionHeader
            title="Report status"
            icon={<FileText className="size-4" aria-hidden />}
          />
          <div className="mt-4">
            <EmptyState variant="inline" title="No report generated" description="Generate a report from this investigation's evidence and findings below." />
          </div>
        </Card>
        <ReportPanel investigationId={investigationId} domain={domain} />
      </div>
    );
  }

  return (
    <Card className="p-6">
      <SectionHeader title="Report status" icon={<FileText className="size-4" aria-hidden />} />
      <dl className="mt-4 grid grid-cols-2 gap-4 sm:grid-cols-4">
        <div>
          <dt className="text-metadata">Status</dt>
          <dd className="mt-1 text-sm font-medium text-emerald-600 dark:text-emerald-400">Generated</dd>
        </div>
        <div>
          <dt className="text-metadata">Generated</dt>
          <dd className="text-technical mt-1 text-sm">{formatDateTime(existing.generatedAt)}</dd>
        </div>
        <div className="col-span-2">
          <dt className="text-metadata">Report ID</dt>
          <dd className="flex items-center gap-1 text-technical mt-1 truncate text-sm">
            {existing.reportId}
            <CopyButton value={existing.reportId} label="report ID" />
          </dd>
        </div>
      </dl>
      <div className="mt-5 flex flex-wrap gap-2">
        <Button asChild size="sm" variant="outline" className="gap-1.5" title="View report (V)">
          <Link href={`/reports/${existing.reportId}`}>
            <Eye className="size-3.5" aria-hidden />
            View report
          </Link>
        </Button>
        <Button
          size="sm"
          onClick={() => download(existing.reportId)}
          disabled={isDownloading}
          className="gap-1.5"
          title="Download report (D)"
        >
          {isDownloading ? <InlineSpinner /> : <FileText className="size-3.5" aria-hidden />}
          {isDownloading ? "Preparing…" : "Download PDF"}
        </Button>
      </div>
    </Card>
  );
}
