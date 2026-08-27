import { RISK_CATEGORY_DISPLAY } from "@/lib/risk";
import { NOT_AVAILABLE } from "@/lib/format";
import { SEVERITY_ORDER } from "@/types/investigation";
import {
  Classification,
  EvidenceSourceEntry,
  GraphContextStrength,
  GraphContextSummary,
  InfrastructureAnalysis,
  InvestigationResult,
  ModelStatus,
  ReportFinding,
  RiskCategory,
  SecurityReport,
  TechnicalEvidenceRow,
  TechnicalEvidenceSection,
} from "@/types/investigation";

/**
 * A TypeScript port of the backend's `ReportBuilder`
 * (`backend/src/services/report/builder.py`) — same deterministic
 * templates, same field derivations, over the frontend's own
 * `InvestigationResult` type. Exists so `MockInvestigationService` can
 * produce a real, fully-structured `SecurityReport` without a backend,
 * mirroring the backend's
 * investigation pipeline. Keep the two in sync by hand — see that file's
 * own note on this project not having a shared schema source yet.
 *
 * No LLM calls, no network requests — every field here is copied or
 * derived from the investigation it's given.
 */

const CLASSIFICATION_LABEL: Record<Classification, string> = {
  [Classification.InsufficientEvidence]: "not assessed",
  [Classification.Legitimate]: "legitimate",
  [Classification.Suspicious]: "suspicious",
  [Classification.Phishing]: "phishing",
};

const GRAPH_CONTEXT_LABEL: Record<GraphContextStrength, string> = {
  [GraphContextStrength.Limited]: "limited",
  [GraphContextStrength.Moderate]: "moderate",
  [GraphContextStrength.Rich]: "rich",
};

const RECOMMENDATION: Record<RiskCategory, string> = {
  // Recommends nothing about the target: there is nothing to base a
  // recommendation on, and "no indicators were identified" would read as
  // reassurance drawn from evidence that was never collected.
  [RiskCategory.Unassessed]:
    "No infrastructure evidence was collected, so this target has not been assessed. Re-run the investigation once the unavailable providers recover; do not read this as a clean result.",
  [RiskCategory.Low]: "No strong malicious indicators were identified in the available evidence.",
  [RiskCategory.Guarded]:
    "Minor signals were observed, none individually conclusive. Standard caution applies; re-check if the target's infrastructure or behavior changes.",
  [RiskCategory.Suspicious]: "Perform additional verification before trusting the target.",
  [RiskCategory.HighRisk]:
    "Treat the target as high risk. Investigate associated infrastructure and avoid interacting with it until additional verification is complete.",
  [RiskCategory.Critical]:
    "Treat the target as high risk and investigate associated infrastructure before allowing interaction.",
};

const GENERAL_DISCLAIMER =
  "PhishScan findings reflect the evidence available to the investigation at the time of analysis. Missing or unavailable enrichment does not imply that no corresponding infrastructure exists.";
const EXPERIMENTAL_MODEL_DISCLAIMER =
  "Model assessment is experimental and should not be interpreted as independently validated production detection. Observed infrastructure and findings are independent of this assessment and are not affected by it.";
const NO_CT_EVIDENCE =
  "No certificate transparency evidence was found. This does not confirm the absence of a TLS certificate — self-signed and unlogged certificates are not visible to certificate transparency.";
const CT_EVIDENCE_LOGGED =
  "A certificate for this domain was observed in public certificate transparency logs. A CT record proves the certificate was issued; it is not evidence about what the domain serves today.";

function newReportId(investigationId: string): string {
  return `report_${investigationId}`;
}

function graphContextSummary(investigation: InvestigationResult): GraphContextSummary {
  const graph = investigation.infrastructureGraph;
  const subjectId = graph.nodes.find((n) => n.isSubject)?.id;
  const neighborIds = new Set<string>();
  let targetDegree = 0;
  if (subjectId) {
    for (const edge of graph.edges) {
      if (edge.source === subjectId) {
        neighborIds.add(edge.target);
        targetDegree += 1;
      } else if (edge.target === subjectId) {
        neighborIds.add(edge.source);
        targetDegree += 1;
      }
    }
  }
  return {
    strength: investigation.graphContextStrength,
    nodeCount: graph.nodes.length,
    edgeCount: graph.edges.length,
    targetDegree,
    neighborCount: neighborIds.size,
    relatedDomainCount: investigation.relatedDomainsTotal,
  };
}

function infrastructureObservations(investigation: InvestigationResult, context: GraphContextSummary): string[] {
  const observations: string[] = [];
  if (context.edgeCount > 0) {
    observations.push(
      `${context.edgeCount} infrastructure relationship${context.edgeCount !== 1 ? "s were" : " was"} observed connecting the target to ${context.neighborCount} distinct piece${context.neighborCount !== 1 ? "s" : ""} of infrastructure.`,
    );
  } else {
    observations.push("No infrastructure relationships were observed for the target.");
  }

  if (context.relatedDomainCount > 0) {
    observations.push(
      `${context.relatedDomainCount} related domain${context.relatedDomainCount !== 1 ? "s" : ""} ${context.relatedDomainCount !== 1 ? "share" : "shares"} infrastructure with the target (${investigation.suspiciousNeighborsCount} flagged as suspicious or worse).`,
    );
  }

  if (context.strength === GraphContextStrength.Limited) {
    observations.push(
      "Graph context for this investigation is limited — this reflects how much infrastructure evidence was available, not the safety of the target.",
    );
  }

  return observations;
}

function technicalEvidence(investigation: InvestigationResult): TechnicalEvidenceSection[] {
  const infra = investigation.infrastructure;
  const nameservers = investigation.dnsRecords.filter((r) => r.type === "NS").map((r) => r.value);
  const certificate = investigation.certificate;

  const row = (label: string, value: string | undefined): TechnicalEvidenceRow => ({ label, value });

  return [
    {
      heading: "Domain",
      rows: [row("Domain", investigation.domain), row("Target URL", investigation.url)],
    },
    { heading: "IP", rows: [row("IP address", infra.ipAddress)] },
    {
      heading: "ASN",
      rows: [
        row("ASN", infra.asn),
        row("Organization", infra.asnOrganization),
        row("Country", infra.country),
        row("Hosting provider", infra.hostingProvider),
        // Only when there is more than one — otherwise the row would assert a
        // count on records that never reported it.
        row(
          "Networks observed",
          (infra.observedAsnCount ?? 0) > 1 ? String(infra.observedAsnCount) : undefined,
        ),
      ],
    },
    {
      heading: "Registrar",
      rows: [
        row("Registrar", infra.registrar),
        row("Registered on", infra.registeredOn ? infra.registeredOn.slice(0, 10) : undefined),
        row("Domain age (days)", infra.domainAgeDays !== undefined ? String(infra.domainAgeDays) : undefined),
      ],
    },
    {
      heading: "Nameservers",
      rows: nameservers.length > 0 ? nameservers.map((ns) => row("Nameserver", ns)) : [row("Nameservers", undefined)],
    },
    {
      heading: "TLS Certificate",
      rows: certificate
        ? [
            row("Issuer", certificate.issuer),
            row("Subject", certificate.subject),
            row("Valid from", certificate.validFrom.slice(0, 10)),
            row("Valid to", certificate.validTo.slice(0, 10)),
            row("Serial number", certificate.serialNumber),
            row("Self-signed", certificate.isSelfSigned ? "Yes" : "No"),
          ]
        : [row("Certificate", undefined)],
    },
    {
      heading: "Certificate Transparency",
      // Keyed off `certificateTransparencyCertificate`, never `certificate`.
      // This section used to read the *live* certificate, so a domain serving
      // a certificate that CT had never recorded — or whose CT lookup failed
      // outright — had "a logged certificate was found" printed into its
      // report, turning a live handshake into a CT log observation. The
      // inverse was just as wrong: a genuine CT record on a host that was down
      // was reported as no CT evidence at all.
      rows: [
        row(
          "CT evidence",
          investigation.certificateTransparencyCertificate ? CT_EVIDENCE_LOGGED : NO_CT_EVIDENCE,
        ),
      ],
    },
    {
      heading: "Observation Timestamps",
      rows: [
        row("Submitted", investigation.submittedAt),
        row("Completed", investigation.completedAt),
        row("Registration observed", infra.registeredOn),
      ],
    },
  ];
}

const CT_EVIDENCE_SOURCE_LABELS: Record<string, string> = {
  crt_sh: "Certificate Transparency (crt.sh)",
  cert_spotter: "Certificate Transparency (Cert Spotter)",
};
const CT_EVIDENCE_SOURCE_FALLBACK = "Certificate Transparency";

/**
 * Name the CT service that actually supplied the certificate. crt.sh is the
 * primary, but the failover queries Cert Spotter whenever crt.sh is
 * unreachable (see `backend/src/providers/ct/failover.py`), and reporting a
 * Cert Spotter certificate as "crt.sh" attributes it to a service that
 * returned an error. The answering provider rides on the graph's CT
 * certificate node provenance (or, when that node merged with an identical
 * live-TLS observation, on the `observed_in_ct` edge). Mirrors the backend's
 * `_ct_evidence_source_label`.
 */
function ctEvidenceSourceLabel(investigation: InvestigationResult): string {
  const graph = investigation.infrastructureGraph;
  for (const node of graph.nodes) {
    if (node.provenance.source === "certificate_transparency") {
      return CT_EVIDENCE_SOURCE_LABELS[node.provenance.provider ?? ""] ?? CT_EVIDENCE_SOURCE_FALLBACK;
    }
  }
  for (const edge of graph.edges) {
    if (edge.provenance.source === "certificate_transparency") {
      return CT_EVIDENCE_SOURCE_LABELS[edge.provenance.provider ?? ""] ?? CT_EVIDENCE_SOURCE_FALLBACK;
    }
  }
  return CT_EVIDENCE_SOURCE_FALLBACK;
}

function evidenceSources(investigation: InvestigationResult): EvidenceSourceEntry[] {
  const infra = investigation.infrastructure;
  const sources: EvidenceSourceEntry[] = [];
  if (investigation.dnsRecords.length > 0) {
    sources.push({ source: "DNS", contribution: `Resolved ${investigation.dnsRecords.length} DNS record(s) for the target.` });
  }
  if (infra.registrar || infra.registeredOn) {
    sources.push({ source: "RDAP", contribution: "Registration, registrar, and registrant details." });
  }
  // Gated on the CT record, not the live certificate — the live TLS handshake
  // and a CT log search are independent observations. `source` names the
  // service that answered, read from provenance rather than hardcoded.
  if (investigation.certificateTransparencyCertificate) {
    sources.push({ source: ctEvidenceSourceLabel(investigation), contribution: "Certificate issuance and validity details." });
  }
  if (infra.asn) {
    sources.push({ source: "ASN", contribution: "Network operator attribution for the hosting IP." });
  }
  return sources;
}

function executiveSummary(investigation: InvestigationResult, context: GraphContextSummary) {
  const verdictLabel = RISK_CATEGORY_DISPLAY[investigation.riskCategory].label;
  const classificationLabel = CLASSIFICATION_LABEL[investigation.classification];
  const disposition = RECOMMENDATION[investigation.riskCategory];

  const findingsCount = investigation.findings.length;
  const findingsClause = findingsCount
    ? `${findingsCount} finding${findingsCount !== 1 ? "s were" : " was"} identified`
    : "No findings were identified";

  // Mirrors the backend's `_executive_summary` branch for the same reason:
  // the standard template would read "assessed it as Not assessed ... with a
  // risk score of 3/100", which is both contradictory and an invitation to
  // read a number that has no evidence behind it.
  const narrative =
    investigation.riskCategory === RiskCategory.Unassessed
      ? `PhishScan investigated ${investigation.domain} but could not assess it: no ` +
        `infrastructure evidence was collected. ${findingsClause}. Infrastructure evidence ` +
        `coverage was ${investigation.evidenceCoverage.toFixed(0)}%. No risk score is reported, ` +
        `because there is no evidence for one to be based on. ${disposition}`
      : `PhishScan investigated ${investigation.domain} and assessed it as ${verdictLabel} ` +
        `(classified as ${classificationLabel}), with a risk score of ` +
        `${investigation.riskScore.toFixed(0)}/100. ${findingsClause}. Infrastructure evidence coverage ` +
        `was ${investigation.evidenceCoverage.toFixed(0)}%, with ${GRAPH_CONTEXT_LABEL[context.strength]} ` +
        `graph context (${context.nodeCount} node(s), ${context.edgeCount} relationship(s), ` +
        `${context.relatedDomainCount} related domain(s)). ${disposition}`;

  return {
    narrative,
    findingsCount,
    relatedDomainsCount: investigation.relatedDomainsTotal,
    evidenceCoverage: investigation.evidenceCoverage,
    recommendedDisposition: disposition,
  };
}

export function buildSecurityReport(investigation: InvestigationResult): SecurityReport {
  const context = graphContextSummary(investigation);
  // Read straight off the investigation — a report must never disagree with
  // the investigation it describes about which detector produced it.
  const modelStatus = investigation.modelStatus;

  const findings: ReportFinding[] = [...investigation.findings]
    .sort((a, b) => SEVERITY_ORDER.indexOf(b.severity) - SEVERITY_ORDER.indexOf(a.severity))
    .map((finding) => ({
      id: finding.id,
      severity: finding.severity,
      title: finding.title,
      description: finding.description,
      evidence: finding.evidence,
      evidenceCount: finding.evidence.length,
      whyItMatters: finding.whyItMatters,
      recommendation: finding.recommendation,
    }));

  const disclaimers = [GENERAL_DISCLAIMER];
  if (modelStatus === ModelStatus.Experimental) disclaimers.push(EXPERIMENTAL_MODEL_DISCLAIMER);

  const infrastructure: InfrastructureAnalysis = {
    graph: investigation.infrastructureGraph,
    graphContext: context,
    observations: infrastructureObservations(investigation, context),
  };

  return {
    metadata: {
      reportId: newReportId(investigation.id),
      investigationId: investigation.id,
      generatedAt: new Date().toISOString(),
      targetUrl: investigation.url,
      domain: investigation.domain,
      verdict: investigation.riskCategory,
      classification: investigation.classification,
      riskScore: investigation.riskScore,
      reportVersion: "PhishScan Report v1.0",
    },
    executiveSummary: executiveSummary(investigation, context),
    assessment: {
      verdict: investigation.riskCategory,
      classification: investigation.classification,
      riskScore: investigation.riskScore,
      modelConfidence: investigation.modelConfidence,
      evidenceCoverage: investigation.evidenceCoverage,
      modelStatus,
    },
    findings,
    infrastructure,
    technicalEvidence: technicalEvidence(investigation),
    evidenceSources: evidenceSources(investigation),
    recommendation: RECOMMENDATION[investigation.riskCategory],
    disclaimers,
  };
}

/** A plain-text rendering of a `SecurityReport` — the mock service's "download" artifact,
 * since there is no client-side PDF renderer. Real backend downloads are an actual PDF;
 * see `HttpInvestigationService.downloadReport`. */
export function buildReportText(report: SecurityReport): string {
  const lines: string[] = [
    "PHISHSCAN — SECURITY INVESTIGATION REPORT",
    report.metadata.reportVersion,
    "",
    `Target: ${report.metadata.domain}`,
    `Investigation: ${report.metadata.investigationId}`,
    `Generated: ${report.metadata.generatedAt}`,
    `Verdict: ${report.metadata.verdict.toUpperCase()}${report.metadata.riskScore !== undefined ? ` (${report.metadata.riskScore.toFixed(0)}/100)` : ""}`,
    "",
    "EXECUTIVE SUMMARY",
    report.executiveSummary.narrative,
    "",
    "KEY FINDINGS",
    ...report.findings.flatMap((f) => [
      `[${f.severity.toUpperCase()}] ${f.id} — ${f.title}`,
      f.description,
      `Why it matters: ${f.whyItMatters}`,
      `Recommendation: ${f.recommendation}`,
      "",
    ]),
    "INFRASTRUCTURE ANALYSIS",
    ...report.infrastructure.observations.map((o) => `- ${o}`),
    "",
    "TECHNICAL EVIDENCE",
    ...report.technicalEvidence.flatMap((section) => [
      section.heading.toUpperCase(),
      ...section.rows.map((r) => `  ${r.label}: ${r.value ?? NOT_AVAILABLE}`),
      "",
    ]),
    "EVIDENCE SOURCES",
    ...report.evidenceSources.map((s) => `- ${s.source}: ${s.contribution}`),
    "",
    "RECOMMENDATION",
    report.recommendation,
    "",
    "LIMITATIONS",
    ...report.disclaimers,
  ];
  return lines.join("\n");
}
