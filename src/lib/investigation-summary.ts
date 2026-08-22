import { RISK_CATEGORY_DISPLAY } from "@/lib/risk";
import { formatDateTime } from "@/lib/format";
import { InvestigationResult, SEVERITY_ORDER } from "@/types/investigation";

/**
 * A plain-text, analyst-shareable summary of a completed investigation —
 * built entirely from fields `InvestigationResult` already carries, for the
 * Quick Actions menu's "Copy investigation summary". Never a generated
 * narrative or an LLM explanation; every line is a real field, and findings
 * are listed by title/severity only (no fabricated rationale beyond what
 * the finding itself already states elsewhere in the UI).
 */
export function buildInvestigationSummaryText(investigation: InvestigationResult): string {
  const risk = RISK_CATEGORY_DISPLAY[investigation.riskCategory];
  const topFindings = [...investigation.findings]
    .sort((a, b) => SEVERITY_ORDER.indexOf(b.severity) - SEVERITY_ORDER.indexOf(a.severity))
    .slice(0, 5);

  const lines = [
    `PhishScan investigation ${investigation.id}`,
    `Target: ${investigation.url}`,
    `Verdict: ${risk.label} (${Math.round(investigation.riskScore)}/100)`,
    `Analyzed: ${formatDateTime(investigation.completedAt ?? investigation.submittedAt)}`,
    `Findings: ${investigation.findings.length}`,
    `Infrastructure: ${investigation.infrastructureGraph.nodes.length} nodes, ${investigation.infrastructureGraph.edges.length} relationships`,
    "",
  ];

  if (topFindings.length > 0) {
    lines.push("Top findings:");
    for (const finding of topFindings) {
      lines.push(`- [${finding.severity.toUpperCase()}] ${finding.title}`);
    }
  } else {
    lines.push("No findings were surfaced.");
  }

  return lines.join("\n");
}
