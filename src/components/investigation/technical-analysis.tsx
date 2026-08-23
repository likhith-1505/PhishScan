"use client";

import { useId, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { ChevronsUpDown, Terminal } from "lucide-react";
import { Card } from "@/components/ui/card";
import { SectionHeader } from "@/components/common/section-header";
import { Divider } from "@/components/common/divider";
import { CopyButton } from "@/components/common/copy-button";
import { formatDate, NOT_AVAILABLE } from "@/lib/format";
import { cn } from "@/lib/utils";
import { InvestigationResult } from "@/types/investigation";
import { ctRecordedADifferentCertificate } from "@/lib/graph-relationships";

interface TechnicalAnalysisProps {
  investigation: InvestigationResult;
  defaultExpanded?: boolean;
}

interface FieldRow {
  label: string;
  value: string | undefined;
  /** Only set for a plain, single identifier — a composite/formatted string (e.g. "AS123 — Provider") isn't a meaningful single copy target. */
  copyLabel?: string;
}

/** Collapsible, structured technical detail. Only ever shows fields that exist — never a fabricated value. */
export function TechnicalAnalysis({ investigation, defaultExpanded = false }: TechnicalAnalysisProps) {
  const [expanded, setExpanded] = useState(defaultExpanded);
  const panelId = useId();
  const { infrastructure, certificate, certificateTransparencyCertificate, dnsRecords } = investigation;
  // Shown separately, and only when they genuinely differ. A CT entry proves a
  // certificate was issued; it is not evidence of what the target is serving.
  // Presenting one as the other is what made an investigation report a Let's
  // Encrypt issuer for a domain serving a Google Trust Services certificate.
  // Decided from the graph, where the backend already recorded certificate
  // identity by DER digest — not by comparing serial numbers, which compared
  // an X.509 serial against a SHA-256 fingerprint and was therefore always
  // unequal. See `ctRecordedADifferentCertificate`.
  const ctDiffers =
    certificateTransparencyCertificate !== undefined &&
    ctRecordedADifferentCertificate(investigation.infrastructureGraph);

  const nameservers = dnsRecords.filter((r) => r.type === "NS").map((r) => r.value);

  const rows: FieldRow[] = [
    { label: "Domain", value: investigation.domain, copyLabel: "domain" },
    { label: "IP address", value: infrastructure.ipAddress, copyLabel: "IP address" },
    // The ASN of the primary address — the one "IP address" above names, not
    // the domain's hosting as a whole. When its other addresses are announced
    // by different networks the row says so, because presenting one network
    // unqualified would read as the only one.
    {
      label: "ASN",
      value: infrastructure.asn
        ? [
            infrastructure.asnOrganization
              ? `${infrastructure.asn} — ${infrastructure.asnOrganization}`
              : infrastructure.asn,
            (infrastructure.observedAsnCount ?? 0) > 1
              ? `(1 of ${infrastructure.observedAsnCount} networks observed)`
              : undefined,
          ]
            .filter(Boolean)
            .join(" ")
        : infrastructure.asn,
    },
    { label: "Registrar", value: infrastructure.registrar },
    { label: "Nameservers", value: nameservers.length > 0 ? nameservers.join(", ") : undefined },
    { label: "Live certificate issuer", value: certificate?.issuer },
    { label: "Live certificate subject", value: certificate?.subject },
    { label: "Live certificate serial", value: certificate?.serialNumber, copyLabel: "certificate serial number" },
    {
      label: "Live certificate validity",
      value: certificate ? `${formatDate(certificate.validFrom)} – ${formatDate(certificate.validTo)}` : undefined,
    },
    ...(ctDiffers
      ? [
          { label: "CT log issuer", value: certificateTransparencyCertificate.issuer },
          {
            label: "CT log validity",
            value: `${formatDate(certificateTransparencyCertificate.validFrom)} – ${formatDate(certificateTransparencyCertificate.validTo)}`,
          },
        ]
      : []),
    {
      label: "Domain age / first observed",
      value:
        infrastructure.domainAgeDays !== undefined && infrastructure.registeredOn
          ? `${infrastructure.domainAgeDays} days (since ${formatDate(infrastructure.registeredOn)})`
          : infrastructure.registeredOn
            ? formatDate(infrastructure.registeredOn)
            : undefined,
    },
    { label: "Related domain count", value: `${investigation.relatedDomainsTotal}` },
  ];

  return (
    <Card className="p-6">
      <button
        type="button"
        onClick={() => setExpanded((v) => !v)}
        aria-expanded={expanded}
        aria-controls={panelId}
        className="group flex w-full items-start justify-between gap-4 rounded-sm text-left outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
      >
        <SectionHeader
          title="Technical analysis"
          description="Raw registration, hosting, and certificate facts."
          icon={<Terminal className="size-4" aria-hidden />}
        />
        <ChevronsUpDown
          className={cn(
            "mt-1 size-4 shrink-0 text-muted-foreground transition-colors duration-150 group-hover:text-foreground",
            expanded && "text-foreground",
          )}
          aria-hidden
        />
      </button>

      <AnimatePresence initial={false}>
        {expanded ? (
          <motion.div
            id={panelId}
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: "auto", opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            transition={{ duration: 0.2, ease: "easeOut" }}
            className="overflow-hidden"
          >
            <Divider className="my-5" />
            <dl className="divide-y divide-border">
              {rows.map((row) => (
                <div key={row.label} className="flex items-center justify-between gap-4 py-2.5 first:pt-0 last:pb-0">
                  <dt className="text-sm text-muted-foreground">{row.label}</dt>
                  <dd
                    className={cn(
                      "flex items-center gap-1 text-right font-mono text-sm",
                      row.value ? "text-foreground" : "text-muted-foreground italic",
                    )}
                  >
                    {row.value ?? NOT_AVAILABLE}
                    {row.value && row.copyLabel ? <CopyButton value={row.value} label={row.copyLabel} /> : null}
                  </dd>
                </div>
              ))}
            </dl>
          </motion.div>
        ) : null}
      </AnimatePresence>
    </Card>
  );
}
