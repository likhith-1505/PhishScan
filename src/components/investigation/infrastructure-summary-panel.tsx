import { Network } from "lucide-react";
import { Card } from "@/components/ui/card";
import { SectionHeader } from "@/components/common/section-header";
import { CopyButton } from "@/components/common/copy-button";
import { formatDate } from "@/lib/format";
import { InvestigationSummary } from "@/types/investigation";

interface InfrastructureSummaryPanelProps {
  infrastructure: InvestigationSummary;
}

function Row({ label, value, copyLabel }: { label: string; value: React.ReactNode; copyLabel?: string }) {
  return (
    <div className="flex items-center justify-between gap-4 py-2.5 first:pt-0 last:pb-0">
      <dt className="text-sm text-muted-foreground">{label}</dt>
      <dd className="flex items-center gap-1 text-right font-mono text-sm text-foreground">
        {value ?? "—"}
        {value && copyLabel ? <CopyButton value={String(value)} label={copyLabel} /> : null}
      </dd>
    </div>
  );
}

/** Registrar, hosting, ASN, and domain-age facts — the raw infrastructure record. */
export function InfrastructureSummaryPanel({ infrastructure }: InfrastructureSummaryPanelProps) {
  return (
    <Card className="p-6">
      <SectionHeader title="Infrastructure" description="Registration and hosting facts." icon={<Network className="size-4" aria-hidden />} />
      <dl className="mt-4 divide-y divide-border">
        <Row label="IP address" value={infrastructure.ipAddress} copyLabel="IP address" />
        <Row label="ASN" value={infrastructure.asn} copyLabel="ASN" />
        <Row label="Hosting provider" value={infrastructure.asnOrganization} />
        <Row label="Country" value={infrastructure.country} />
        <Row label="Registrar" value={infrastructure.registrar} />
        <Row label="Registered on" value={formatDate(infrastructure.registeredOn)} />
        <Row label="Domain age" value={infrastructure.domainAgeDays !== undefined ? `${infrastructure.domainAgeDays} days` : undefined} />
      </dl>
    </Card>
  );
}
