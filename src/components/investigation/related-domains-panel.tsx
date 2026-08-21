import { Link2 } from "lucide-react";
import { Card } from "@/components/ui/card";
import { SectionHeader } from "@/components/common/section-header";
import { StatusBadge } from "@/components/common/status-badge";
import { EmptyState } from "@/components/common/empty-state";
import { CopyButton } from "@/components/common/copy-button";
import { RISK_CATEGORY_DISPLAY } from "@/lib/risk";
import { RELATION_LABEL } from "@/lib/graph-labels";
import { RelatedDomain } from "@/types/investigation";

interface RelatedDomainsPanelProps {
  domains: RelatedDomain[];
}

export function RelatedDomainsPanel({ domains }: RelatedDomainsPanelProps) {
  return (
    <Card className="p-6">
      <SectionHeader
        title="Related domains"
        description="Other domains sharing infrastructure with this one."
        icon={<Link2 className="size-4" aria-hidden />}
      />
      <div className="mt-4">
        {domains.length === 0 ? (
          <EmptyState variant="inline" title="No related domains found" description="No infrastructure overlap with other known domains was detected." />
        ) : (
          <ul className="divide-y divide-border">
            {domains.map((related) => (
              <li key={related.domain} className="flex items-center justify-between gap-4 py-3 first:pt-0 last:pb-0">
                <div>
                  <p className="flex items-center gap-1 font-mono text-sm text-foreground">
                    {related.domain}
                    <CopyButton value={related.domain} label="related domain" />
                  </p>
                  <p className="mt-0.5 text-xs text-muted-foreground">{RELATION_LABEL[related.relation]}</p>
                </div>
                <StatusBadge display={RISK_CATEGORY_DISPLAY[related.riskCategory]} size="sm" />
              </li>
            ))}
          </ul>
        )}
      </div>
    </Card>
  );
}
