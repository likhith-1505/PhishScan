import { Clock, Waypoints } from "lucide-react";
import { SectionHeader } from "@/components/common/section-header";
import { EmptyState } from "@/components/common/empty-state";
import { sourceLabel } from "@/lib/evidence-source";
import { ctRecordedADifferentCertificate } from "@/lib/graph-relationships";
import { EvidenceNavigationTarget } from "@/components/investigation/evidence-list";
import { InfrastructureRelation, InvestigationResult } from "@/types/investigation";

interface TimelineEvent {
  timestamp: string;
  eventType: string;
  description: string;
  source: string;
  /** The graph entity this event is actually about, when one exists — drives the "View Evidence" action (§17). */
  entityId?: string;
}

/**
 * Derives a chronological list of infrastructure observations from fields
 * `InvestigationResult` already carries — never a new backend field, never
 * a fabricated timestamp. Each event only exists here because a real
 * timestamp backs it (registration date, certificate issuance, this
 * investigation's own submit/complete time); there is deliberately no
 * "timestamp unavailable" placeholder event, because an event with no real
 * timestamp is simply not constructed at all.
 */
function buildTimeline(investigation: InvestigationResult): TimelineEvent[] {
  const events: TimelineEvent[] = [];
  const subjectNode = investigation.infrastructureGraph.nodes.find((n) => n.isSubject);

  if (investigation.infrastructure.registeredOn) {
    events.push({
      timestamp: investigation.infrastructure.registeredOn,
      eventType: "Domain registered",
      description: `Registration observed for ${investigation.domain}${investigation.infrastructure.registrar ? ` via ${investigation.infrastructure.registrar}` : ""}.`,
      source: "rdap",
      entityId: subjectNode?.id,
    });
  }

  // Anchored to the specific node each certificate is, found through the
  // relationship that identifies it — not `find(type === "tls_certificate")`,
  // which returns whichever certificate node happens to come first and can
  // therefore attribute a live observation to a CT log entry or vice versa.
  const graph = investigation.infrastructureGraph;
  const nodeFor = (relation: InfrastructureRelation): string | undefined =>
    graph.edges.find((e) => e.relation === relation)?.target;

  if (investigation.certificate) {
    events.push({
      timestamp: investigation.certificate.validFrom,
      eventType: "Certificate issued",
      description: `Certificate now being served was issued by ${investigation.certificate.issuer}.`,
      source: "live_tls",
      entityId: nodeFor("presents_cert"),
    });
  }

  // Only when it is genuinely a different certificate — otherwise this would
  // report one issuance twice under two labels.
  const ctCertificate = investigation.certificateTransparencyCertificate;
  if (ctCertificate && ctRecordedADifferentCertificate(investigation.infrastructureGraph)) {
    events.push({
      timestamp: ctCertificate.validFrom,
      eventType: "Certificate logged in CT",
      description: `A public CT log recorded a certificate issued by ${ctCertificate.issuer}.`,
      source: "certificate_transparency",
      entityId: nodeFor("observed_in_ct"),
    });
  }

  events.push({
    timestamp: investigation.submittedAt,
    eventType: "Investigation submitted",
    description: `Investigation started for ${investigation.domain}.`,
    source: "target",
  });

  if (investigation.completedAt) {
    const g = graph;
    events.push({
      timestamp: investigation.completedAt,
      eventType: "Infrastructure observed",
      description: `DNS, ASN, and registration data collected — ${g.nodes.length} node(s), ${g.edges.length} relationship(s).`,
      source: "dns",
    });
  }

  return events.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
}

function groupByDay(events: TimelineEvent[]): { day: string; events: TimelineEvent[] }[] {
  const groups: { day: string; events: TimelineEvent[] }[] = [];
  for (const event of events) {
    const day = new Date(event.timestamp).toLocaleDateString(undefined, {
      day: "2-digit",
      month: "short",
      year: "numeric",
    });
    const existing = groups.find((g) => g.day === day);
    if (existing) existing.events.push(event);
    else groups.push({ day, events: [event] });
  }
  return groups;
}

interface EvidenceTimelineProps {
  investigation: InvestigationResult;
  onNavigateToEntity?: (target: EvidenceNavigationTarget) => void;
}

/** A professional vertical technical timeline — see the spec's "not a social-media timeline" note. */
export function EvidenceTimeline({ investigation, onNavigateToEntity }: EvidenceTimelineProps) {
  const groups = groupByDay(buildTimeline(investigation));
  const nodeIds = new Set(investigation.infrastructureGraph.nodes.map((n) => n.id));

  return (
    <div className="rounded-lg border border-border bg-surface-1 p-6">
      <SectionHeader
        title="Evidence timeline"
        description="The sequence of infrastructure observations behind this investigation."
        icon={<Clock className="size-4" aria-hidden />}
      />
      {groups.length === 0 ? (
        <div className="mt-4">
          <EmptyState variant="inline" title="No timestamped observations" description="No dated infrastructure evidence was available for this investigation." />
        </div>
      ) : (
        <div className="mt-5 space-y-6">
          {groups.map((group) => (
            <div key={group.day}>
              <p className="text-metadata">{group.day}</p>
              <div className="mt-2 border-l border-border pl-4">
                {group.events.map((event, index) => (
                  <div key={index} className="relative pb-4 last:pb-0">
                    <span
                      aria-hidden
                      className="absolute top-1.5 -left-[18.5px] size-2 rounded-full border-2 border-card bg-brand"
                    />
                    <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5">
                      <p className="text-technical text-xs text-muted-foreground">
                        {new Date(event.timestamp).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" })}
                      </p>
                      <p className="text-[11px] font-medium tracking-wide text-muted-foreground uppercase">
                        {sourceLabel(event.source)}
                      </p>
                    </div>
                    <p className="mt-0.5 text-sm font-medium text-foreground">{event.eventType}</p>
                    <p className="mt-0.5 text-sm text-muted-foreground">{event.description}</p>
                    {event.entityId && nodeIds.has(event.entityId) && onNavigateToEntity ? (
                      <button
                        type="button"
                        onClick={() => onNavigateToEntity({ kind: "node", id: event.entityId as string })}
                        className="mt-1.5 inline-flex items-center gap-1 rounded-sm text-[11px] font-medium text-brand outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring/50"
                      >
                        <Waypoints className="size-3 shrink-0" aria-hidden />
                        View evidence
                      </button>
                    ) : null}
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
