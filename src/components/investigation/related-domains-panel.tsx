import { Link2 } from "lucide-react";
import { Card } from "@/components/ui/card";
import { SectionHeader } from "@/components/common/section-header";
import { StatusBadge } from "@/components/common/status-badge";
import { EmptyState } from "@/components/common/empty-state";
import { RISK_CATEGORY_DISPLAY } from "@/lib/risk";
import { RelatedDomain } from "@/types/investigation";

interface RelatedDomainsPanelProps {
  domains: RelatedDomain[];
}

const RELATION_LABEL: Record<RelatedDomain["relation"], string> = {
  resolves_to: "Shares resolution",
  shares_asn: "Shares ASN",
  shares_certificate: "Shares certificate",
  shares_registrar: "Shares registrar",
  shares_nameserver: "Shares nameserver",
  related_domain: "Related domain",
  shares_san: "Shares certificate SAN",
  structurally_identical_to: "Structurally identical",
};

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
          <EmptyState title="No related domains found" description="No infrastructure overlap with other known domains was detected." />
        ) : (
          <ul className="divide-y divide-border">
            {domains.map((related) => (
              <li key={related.domain} className="flex items-center justify-between gap-4 py-3 first:pt-0 last:pb-0">
                <div>
                  <p className="font-mono text-sm text-foreground">{related.domain}</p>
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
