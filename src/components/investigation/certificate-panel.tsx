import { FileKey } from "lucide-react";
import { Card } from "@/components/ui/card";
import { SectionHeader } from "@/components/common/section-header";
import { StatusBadge } from "@/components/common/status-badge";
import { EmptyState } from "@/components/common/empty-state";
import { formatDate } from "@/lib/format";
import { SIGNAL_SEVERITY_DISPLAY } from "@/lib/risk";
import { CertificateInfo, SignalSeverity } from "@/types/investigation";

interface CertificatePanelProps {
  certificate?: CertificateInfo;
}

export function CertificatePanel({ certificate }: CertificatePanelProps) {
  return (
    <Card className="p-6">
      <SectionHeader title="TLS certificate" icon={<FileKey className="size-4" aria-hidden />} />
      {!certificate ? (
        <div className="mt-4">
          <EmptyState
            variant="inline"
            title="No certificate transparency evidence"
            description="No logged certificate was found for this domain. This does not confirm the site has no TLS — self-signed and unlogged certificates aren't visible to certificate transparency, so absence of evidence here isn't evidence of absence."
          />
        </div>
      ) : (
        <div className="mt-4 space-y-4">
          {certificate.isSelfSigned ? (
            <StatusBadge display={SIGNAL_SEVERITY_DISPLAY[SignalSeverity.HighRisk]} size="sm" />
          ) : (
            <StatusBadge display={SIGNAL_SEVERITY_DISPLAY[SignalSeverity.Info]} size="sm" />
          )}
          <dl className="divide-y divide-border">
            <div className="flex items-center justify-between gap-4 py-2.5 first:pt-0">
              <dt className="text-sm text-muted-foreground">Issuer</dt>
              <dd className="text-right text-sm text-foreground">{certificate.issuer}</dd>
            </div>
            <div className="flex items-center justify-between gap-4 py-2.5">
              <dt className="text-sm text-muted-foreground">Subject</dt>
              <dd className="text-right font-mono text-sm text-foreground">{certificate.subject}</dd>
            </div>
            <div className="flex items-center justify-between gap-4 py-2.5">
              <dt className="text-sm text-muted-foreground">Valid from</dt>
              <dd className="text-right text-sm text-foreground">{formatDate(certificate.validFrom)}</dd>
            </div>
            <div className="flex items-center justify-between gap-4 py-2.5 last:pb-0">
              <dt className="text-sm text-muted-foreground">Valid until</dt>
              <dd className="text-right text-sm text-foreground">{formatDate(certificate.validTo)}</dd>
            </div>
          </dl>
        </div>
      )}
    </Card>
  );
}
