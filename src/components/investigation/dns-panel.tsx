import { Server } from "lucide-react";
import { Card } from "@/components/ui/card";
import { SectionHeader } from "@/components/common/section-header";
import { Badge } from "@/components/ui/badge";
import { CopyButton } from "@/components/common/copy-button";
import { DnsRecord } from "@/types/investigation";

interface DnsPanelProps {
  records: DnsRecord[];
}

export function DnsPanel({ records }: DnsPanelProps) {
  return (
    <Card className="p-6">
      <SectionHeader title="DNS records" icon={<Server className="size-4" aria-hidden />} />
      <div className="mt-4 overflow-x-auto">
        <table className="w-full text-left text-sm">
          <caption className="sr-only">DNS records for the investigated domain</caption>
          <thead>
            <tr className="border-b border-border text-xs uppercase tracking-wide text-muted-foreground">
              <th scope="col" className="py-2 pr-4 font-medium">Type</th>
              <th scope="col" className="py-2 pr-4 font-medium">Value</th>
              <th scope="col" className="py-2 font-medium">TTL</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {records.map((record, index) => (
              <tr key={`${record.type}-${index}`}>
                <td className="py-2.5 pr-4">
                  <Badge variant="outline" className="font-mono">{record.type}</Badge>
                </td>
                <td className="py-2.5 pr-4">
                  <span className="inline-flex items-center gap-1 font-mono text-foreground">
                    {record.value}
                    <CopyButton value={record.value} label={`${record.type} record value`} />
                  </span>
                </td>
                <td className="py-2.5 font-mono text-muted-foreground">{record.ttl}s</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}
