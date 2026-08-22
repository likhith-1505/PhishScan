import { cn } from "@/lib/utils";
import { EvidenceProvenance, EvidenceStatus } from "@/types/investigation";
import { sourceLabel } from "@/lib/evidence-source";

/**
 * How a single node or edge's evidence should be read.
 *
 * `observed` renders nothing at all. That asymmetry is deliberate: directly
 * observed, current evidence is the baseline an analyst should be able to
 * assume, so decorating it adds noise. Anything weaker than that — a log
 * entry describing the past, a value a simulator invented, a fact computed
 * rather than reported — has to announce itself, because the failure this
 * guards against is fabricated infrastructure reading exactly like resolved
 * infrastructure.
 */
const STATUS_DISPLAY: Record<Exclude<EvidenceStatus, "observed">, { label: string; title: string; className: string }> = {
  simulated: {
    label: "Simulated",
    title: "Fabricated by a mock provider. Not a real-world fact.",
    className: "border-amber-500/40 bg-amber-500/10 !text-amber-600 dark:!text-amber-400",
  },
  historical: {
    label: "Historical",
    title: "Really observed, but by a log describing the past — not evidence of what is being served now.",
    className: "border-border bg-surface-2 text-muted-foreground",
  },
  derived: {
    label: "Derived",
    title: "Computed by comparing separately-observed facts, not reported by any single provider.",
    className: "border-border bg-surface-2 text-muted-foreground",
  },
  unavailable: {
    label: "Unattributed",
    title: "No provider identified itself for this evidence, so it cannot be vouched for.",
    className: "border-border bg-surface-2 text-muted-foreground",
  },
};

export function ProvenanceTag({ provenance, className }: { provenance: EvidenceProvenance; className?: string }) {
  if (provenance.status === "observed") return null;
  const display = STATUS_DISPLAY[provenance.status];
  return (
    <span
      title={`${display.title}${provenance.provider ? ` (${provenance.provider})` : ""}`}
      className={cn("text-metadata rounded-md border px-1.5 py-0.5", display.className, className)}
    >
      {display.label}
    </span>
  );
}

/** "DNS · dns_resolver" — the category an analyst reasons about, plus the provider that makes it auditable. */
export function provenanceSourceText(provenance: EvidenceProvenance): string {
  const category = sourceLabel(provenance.source);
  return provenance.provider ? `${category} · ${provenance.provider}` : category;
}
