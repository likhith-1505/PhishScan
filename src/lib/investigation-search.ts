import { sourceLabel } from "@/lib/evidence-source";
import { NODE_TYPE_LABEL } from "@/components/investigation/infrastructure-graph";
import { RELATION_LABEL } from "@/lib/graph-labels";
import { EvidenceNavigationTarget } from "@/components/investigation/evidence-list";
import { Command } from "@/hooks/use-command-registry";
import { InvestigationResult } from "@/types/investigation";

export interface InvestigationSearchActions {
  goToOverview: () => void;
  focusFinding: (findingId: string) => void;
  navigateToEntity: (target: EvidenceNavigationTarget) => void;
  goToEvidence: () => void;
}

/**
 * The Investigation Command Center (⌘/Ctrl+K's investigation-scoped
 * results) IS the command registry — every entry here is a real `Command`
 * (see `use-command-registry.tsx`), registered by `investigate-workflow.tsx`
 * alongside its tab-jump commands, so the palette needs no second search
 * system or separate results list; it already renders whatever's
 * registered, grouped by `group` (see `command-palette.tsx`). These just
 * never carry a `shortcut` — there are too many (one per finding/node/edge)
 * to be memorizable keys, so they're findable by typing only.
 *
 * Pure and synchronous over an already-loaded `InvestigationResult`. Covers
 * the target/investigation id, every finding, every infrastructure node,
 * every relationship, and every evidence source actually present — nothing
 * fabricated; an entity that doesn't exist in this investigation produces
 * no entry.
 */
export function buildInvestigationSearchItems(investigation: InvestigationResult, actions: InvestigationSearchActions): Command[] {
  const items: Command[] = [
    {
      id: "search-target",
      group: "Overview",
      label: `${investigation.domain} (target)`,
      keywords: [investigation.url, investigation.domain],
      run: actions.goToOverview,
    },
    {
      id: "search-investigation-id",
      group: "Overview",
      label: `${investigation.id} (investigation ID)`,
      keywords: [investigation.id],
      run: actions.goToOverview,
    },
  ];

  for (const finding of investigation.findings) {
    items.push({
      id: `search-finding-${finding.id}`,
      group: "Findings",
      label: `${finding.title} (${finding.id})`,
      keywords: [finding.id, finding.title, finding.description],
      run: () => actions.focusFinding(finding.id),
    });
  }

  for (const node of investigation.infrastructureGraph.nodes) {
    if (node.isSubject) continue; // already covered by the "target" entry above
    items.push({
      id: `search-node-${node.id}`,
      group: "Infrastructure",
      label: `${node.label} (${NODE_TYPE_LABEL[node.type]})`,
      keywords: [node.label, node.type, node.meta ?? ""],
      run: () => actions.navigateToEntity({ kind: "node", id: node.id }),
    });
  }

  for (const edge of investigation.infrastructureGraph.edges) {
    const relationLabel = edge.label ?? RELATION_LABEL[edge.relation];
    const sourceNode = investigation.infrastructureGraph.nodes.find((n) => n.id === edge.source);
    const targetNode = investigation.infrastructureGraph.nodes.find((n) => n.id === edge.target);
    const endpoints = sourceNode && targetNode ? ` (${sourceNode.label} → ${targetNode.label})` : "";
    items.push({
      id: `search-edge-${edge.id}`,
      group: "Relationships",
      label: `${relationLabel}${endpoints}`,
      keywords: [edge.relation, relationLabel, sourceNode?.label ?? "", targetNode?.label ?? ""],
      run: () => actions.navigateToEntity({ kind: "edge", id: edge.id }),
    });
  }

  const distinctSources = new Set<string>();
  for (const finding of investigation.findings) {
    for (const evidence of finding.evidence) {
      if (evidence.source) distinctSources.add(evidence.source);
    }
  }
  for (const source of distinctSources) {
    items.push({
      id: `search-source-${source}`,
      group: "Evidence",
      label: `${sourceLabel(source)} (evidence source)`,
      keywords: [source, sourceLabel(source)],
      run: actions.goToEvidence,
    });
  }

  return items;
}
