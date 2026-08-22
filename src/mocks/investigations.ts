import {
  CertificateInfo,
  Classification,
  DnsRecord,
  EvidenceSignal,
  Finding,
  GraphContextStrength,
  InfrastructureEdge,
  InfrastructureGraph,
  InfrastructureNode,
  InvestigationDiagnostics,
  InvestigationResult,
  InvestigationStatus,
  InvestigationSummary,
  RelatedDomain,
  RiskCategory,
  Severity,
  SignalCategory,
  SignalSeverity,
  StructuredReason,
  EnrichmentProvenance,
} from "@/types/investigation";
import { riskCategoryFromScore } from "@/lib/risk";
import { investigationResultSchema } from "@/types/schemas";
import { extractHostnameGuess } from "@/lib/url";

/**
 * MOCK DATA ONLY.
 *
 * Everything in this file is fabricated for UI development and demos. It
 * does not reflect real threat intelligence, real model output, or real
 * infrastructure analysis, and must never be presented as such. The real
 * backend will replace `MockInvestigationService` without requiring any
 * change to consuming components (see services/investigation-service.ts).
 */

let counter = 0;
function nextId(prefix: string): string {
  counter += 1;
  return `${prefix}_${Date.now().toString(36)}${counter}`;
}

/** Small deterministic string hash so the same URL always yields the same demo result. */
function hashString(input: string): number {
  let hash = 0;
  for (let i = 0; i < input.length; i += 1) {
    hash = (hash << 5) - hash + input.charCodeAt(i);
    hash |= 0;
  }
  return Math.abs(hash);
}

function clamp(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, value));
}

const SUSPICIOUS_KEYWORDS = ["login", "secure", "verify", "account", "update", "signin", "wallet", "confirm"];
const BRAND_LOOKALIKES = ["paypal", "microsoft", "google", "apple", "amazon", "bankofamerica", "chase"];
const KNOWN_BRANDS = ["google.com", "apple.com", "microsoft.com", "amazon.com", "wikipedia.org", "github.com"];

interface DomainProfile {
  domain: string;
  score: number;
  hasBrandLookalike: boolean;
  hasSuspiciousKeyword: boolean;
  usesFreeTld: boolean;
  domainAgeDays: number;
  isSelfSigned: boolean;
}

function buildProfile(domain: string, seed: number): DomainProfile {
  // Compare the bare registrable-ish hostname so "www.wikipedia.org" still
  // matches "wikipedia.org" — a leading "www." should not defeat a known-brand match.
  const isKnownBrand = KNOWN_BRANDS.includes(domain.replace(/^www\./, ""));
  const hasLookalike = !isKnownBrand && BRAND_LOOKALIKES.some((b) => domain.includes(b));
  const hasKeyword = SUSPICIOUS_KEYWORDS.some((k) => domain.includes(k));
  const freeTlds = [".xyz", ".top", ".zip", ".tk", ".click", ".icu"];
  const usesFreeTld = freeTlds.some((t) => domain.endsWith(t));
  const domainAgeDays = isKnownBrand ? 4000 + (seed % 3000) : seed % 60;

  let score = seed % 18; // baseline noise 0-17
  if (isKnownBrand) score = seed % 6;
  if (hasLookalike) score += 45;
  if (hasKeyword) score += 20;
  if (usesFreeTld) score += 15;
  if (domainAgeDays < 30) score += 15;
  score = clamp(score, 2, 98);

  return {
    domain,
    score,
    hasBrandLookalike: hasLookalike,
    hasSuspiciousKeyword: hasKeyword,
    usesFreeTld,
    domainAgeDays,
    isSelfSigned: usesFreeTld && seed % 3 === 0,
  };
}

/**
 * What the model concluded, independent of the numeric score bucket. A
 * lookalike domain is classified Phishing once it also shows at least one
 * corroborating infrastructure red flag; an isolated weaker signal earns
 * only a Suspicious classification.
 */
function classifyProfile(profile: DomainProfile): Classification {
  if (profile.hasBrandLookalike && (profile.usesFreeTld || profile.domainAgeDays < 30 || profile.isSelfSigned)) {
    return Classification.Phishing;
  }
  if (profile.hasBrandLookalike || profile.hasSuspiciousKeyword || profile.usesFreeTld || profile.domainAgeDays < 14) {
    return Classification.Suspicious;
  }
  return Classification.Legitimate;
}

/** Newer domains have less observable history — less to analyze, not evidence of safety. */
function graphContextStrengthFor(profile: DomainProfile): GraphContextStrength {
  if (profile.domainAgeDays > 1000) return GraphContextStrength.Rich;
  if (profile.domainAgeDays > 90) return GraphContextStrength.Moderate;
  return GraphContextStrength.Limited;
}

function riskCategorySeverityFor(category: RiskCategory): SignalSeverity {
  if (category === RiskCategory.Guarded) return SignalSeverity.Low;
  return category as unknown as SignalSeverity;
}

function buildSemanticSignals(profile: DomainProfile, seed: number): EvidenceSignal[] {
  const signals: EvidenceSignal[] = [];

  if (profile.hasBrandLookalike) {
    signals.push({
      id: nextId("sig"),
      category: SignalCategory.UrlSemantics,
      label: "Brand impersonation pattern",
      description: "The domain references a well-known brand name it does not belong to.",
      severity: SignalSeverity.HighRisk,
      detail: profile.domain,
    });
  }

  if (profile.hasSuspiciousKeyword) {
    signals.push({
      id: nextId("sig"),
      category: SignalCategory.UrlSemantics,
      label: "Credential-harvesting keyword",
      description: "Path or hostname contains a keyword commonly used in phishing lures.",
      severity: SignalSeverity.Suspicious,
    });
  }

  if (profile.usesFreeTld) {
    signals.push({
      id: nextId("sig"),
      category: SignalCategory.UrlSemantics,
      label: "Low-cost top-level domain",
      description: "Registered under a TLD frequently used for disposable phishing domains.",
      severity: SignalSeverity.Suspicious,
    });
  }

  signals.push({
    id: nextId("sig"),
    category: SignalCategory.UrlSemantics,
    label: "Hostname entropy",
    description: "Character-level entropy of the hostname is within the expected range for its length.",
    severity: seed % 7 === 0 ? SignalSeverity.Suspicious : SignalSeverity.Info,
  });

  signals.push({
    id: nextId("sig"),
    category: SignalCategory.UrlSemantics,
    label: "Subdomain depth",
    description: `Hostname resolves at ${profile.domain.split(".").length - 1} subdomain level(s), consistent with typical usage.`,
    severity: SignalSeverity.Info,
  });

  return signals;
}

function buildInfrastructureSignals(profile: DomainProfile, seed: number): EvidenceSignal[] {
  const signals: EvidenceSignal[] = [];

  if (profile.domainAgeDays < 30) {
    signals.push({
      id: nextId("sig"),
      category: SignalCategory.Infrastructure,
      label: "Newly registered domain",
      description: `Domain was registered ${profile.domainAgeDays} day(s) ago, well inside the high-risk window.`,
      severity: SignalSeverity.HighRisk,
    });
  } else {
    signals.push({
      id: nextId("sig"),
      category: SignalCategory.Infrastructure,
      label: "Domain age",
      description: `Domain has been registered for ${profile.domainAgeDays.toLocaleString()} day(s).`,
      severity: SignalSeverity.Info,
    });
  }

  if (profile.isSelfSigned) {
    signals.push({
      id: nextId("sig"),
      category: SignalCategory.Certificate,
      label: "Self-signed certificate",
      description: "TLS certificate is self-signed rather than issued by a public certificate authority.",
      severity: SignalSeverity.HighRisk,
    });
  } else {
    signals.push({
      id: nextId("sig"),
      category: SignalCategory.Certificate,
      label: "Certificate authority",
      description: "TLS certificate was issued by a recognized public certificate authority.",
      severity: SignalSeverity.Info,
    });
  }

  signals.push({
    id: nextId("sig"),
    category: SignalCategory.Infrastructure,
    label: "Hosting reputation",
    description:
      seed % 4 === 0
        ? "IP range has hosted multiple previously reported phishing domains."
        : "IP range has no significant history of abuse reports.",
    severity: seed % 4 === 0 ? SignalSeverity.Suspicious : SignalSeverity.Info,
  });

  signals.push({
    id: nextId("sig"),
    category: SignalCategory.Dns,
    label: "Nameserver diversity",
    description: "Domain shares nameservers with a small, tightly-clustered set of other domains.",
    severity: seed % 5 === 0 ? SignalSeverity.Suspicious : SignalSeverity.Info,
  });

  return signals;
}

function buildReasons(profile: DomainProfile): StructuredReason[] {
  const reasons: StructuredReason[] = [];

  if (profile.hasBrandLookalike) {
    reasons.push({
      id: nextId("reason"),
      label: "Impersonates a recognized brand",
      description: "The hostname is designed to visually resemble a trusted organization's domain.",
      severity: SignalSeverity.HighRisk,
      weight: 0.4,
    });
  }
  if (profile.domainAgeDays < 30) {
    reasons.push({
      id: nextId("reason"),
      label: "Recently registered infrastructure",
      description: "Domains used in active phishing campaigns are disproportionately new.",
      severity: SignalSeverity.HighRisk,
      weight: 0.25,
    });
  }
  if (profile.hasSuspiciousKeyword) {
    reasons.push({
      id: nextId("reason"),
      label: "Credential-themed URL path",
      description: "The URL structure mirrors common account-verification phishing lures.",
      severity: SignalSeverity.Suspicious,
      weight: 0.2,
    });
  }
  if (profile.isSelfSigned) {
    reasons.push({
      id: nextId("reason"),
      label: "Non-standard certificate issuance",
      description: "Self-signed certificates are atypical for legitimate production services.",
      severity: SignalSeverity.Suspicious,
      weight: 0.15,
    });
  }
  if (reasons.length === 0) {
    reasons.push({
      id: nextId("reason"),
      label: "No corroborating risk indicators",
      description: "Semantic, infrastructure, and certificate checks did not surface meaningful concerns.",
      severity: SignalSeverity.Info,
      weight: 1,
    });
  }

  return reasons;
}

/**
 * Curated, expandable findings — the Key Findings section. Distinct from
 * `buildReasons` (a ranked contribution list): findings are fewer, richer,
 * and each carries its own evidence, rationale, and recommendation.
 */
function buildFindings(profile: DomainProfile, siblingDomains: string[]): Finding[] {
  const findings: Finding[] = [];
  let sequence = 0;
  function nextFindingId(): string {
    sequence += 1;
    return `FS-${String(sequence).padStart(3, "0")}`;
  }
  // Deterministic per finding — mirrors the backend's `utils.ids.evidence_id`
  // scheme exactly, so mock and real evidence ids look the same shape.
  function withEvidenceIds(findingIdValue: string, items: Omit<Finding["evidence"][number], "id">[]) {
    return items.map((item, i) => ({ ...item, id: `${findingIdValue}-EV-${i + 1}` }));
  }

  if (profile.hasBrandLookalike) {
    const fid = nextFindingId();
    findings.push({
      id: fid,
      severity: Severity.Critical,
      title: "Brand Impersonation Pattern",
      description:
        "The hostname incorporates a well-known brand name it has no ownership relationship with, structured to resemble that brand's real domain.",
      evidence: withEvidenceIds(fid, [
        { type: "hostname", label: "Hostname", value: profile.domain, source: "url_semantics", entityId: "node_domain" },
        {
          type: "lexical_match",
          label: "Matched brand token",
          value: BRAND_LOOKALIKES.find((b) => profile.domain.includes(b)) ?? "unknown",
          source: "url_semantics",
        },
      ]),
      whyItMatters:
        "Brand impersonation is the single strongest predictor of credential-phishing intent across observed campaigns.",
      recommendation: "Do not enter credentials on this domain. Verify the brand's URL directly from a bookmark or search.",
    });
  }

  if (profile.domainAgeDays < 30) {
    const fid = nextFindingId();
    findings.push({
      id: fid,
      severity: Severity.High,
      title: "Recently Registered Domain",
      description: `This domain was registered ${profile.domainAgeDays} day(s) ago, placing it well inside the window most associated with short-lived phishing infrastructure.`,
      evidence: withEvidenceIds(fid, [
        {
          type: "domain_age",
          label: "Domain age",
          value: `${profile.domainAgeDays} days`,
          source: "rdap",
          entityId: "node_domain",
        },
      ]),
      whyItMatters: "Domains used in active phishing campaigns are disproportionately new, often registered within days of use.",
      recommendation: "Treat new domains requesting credentials or payment information with elevated caution.",
    });
  }

  if (siblingDomains.length > 0) {
    const fid = nextFindingId();
    findings.push({
      id: fid,
      severity: Severity.High,
      title: "Suspicious Certificate Relationship",
      description: `This domain shares TLS certificate infrastructure with ${siblingDomains.length} other recently observed domain(s).`,
      // Deliberately no `entityId`/`relationshipId` here: this mock's
      // sibling-domain list isn't generated from the same seed as the mock
      // graph's sibling nodes, so there's no *real* corresponding graph
      // entity to point at — never fabricate a link that isn't reliably
      // true, even in mock mode.
      evidence: withEvidenceIds(
        fid,
        siblingDomains.slice(0, 3).map((d, i) => ({
          type: "shared_certificate",
          label: `Related domain ${i + 1}`,
          value: d,
          source: "derived-from-observation",
        })),
      ),
      whyItMatters:
        "Domains that share certificate or hosting infrastructure with a cluster of similarly-named domains are frequently provisioned by the same phishing operator.",
      recommendation: "Investigate the related domains for the same infrastructure pattern before trusting any of them.",
    });
  }

  if (profile.isSelfSigned) {
    const fid = nextFindingId();
    findings.push({
      id: fid,
      severity: Severity.Medium,
      title: "Self-Signed TLS Certificate",
      description: "The site's TLS certificate is self-signed rather than issued by a recognized public certificate authority.",
      evidence: withEvidenceIds(fid, [
        {
          type: "certificate",
          label: "Issuer",
          value: "Self-signed",
          source: "certificate_transparency",
          entityId: "node_cert",
          relationshipId: "edge_domain_presents_cert",
        },
      ]),
      whyItMatters: "Legitimate production services overwhelmingly use publicly trusted certificate authorities.",
      recommendation: "Treat self-signed certificates on consumer-facing login pages as a strong caution signal.",
    });
  }

  if (profile.usesFreeTld) {
    const fid = nextFindingId();
    findings.push({
      id: fid,
      severity: Severity.Medium,
      title: "Low-Cost Top-Level Domain",
      description: `The domain is registered under a TLD (.${profile.domain.split(".").pop()}) disproportionately used for disposable phishing infrastructure.`,
      evidence: withEvidenceIds(fid, [
        {
          type: "tld",
          label: "Top-level domain",
          value: `.${profile.domain.split(".").pop()}`,
          source: "url_semantics",
          entityId: "node_domain",
        },
      ]),
      whyItMatters: "Low-cost TLDs lower the barrier to registering large numbers of short-lived lookalike domains.",
      recommendation: "Weigh this alongside other signals; the TLD alone is not conclusive.",
    });
  }

  if (findings.length === 0) {
    const fid = nextFindingId();
    findings.push({
      id: fid,
      severity: Severity.Low,
      title: "No Corroborating Findings",
      description: "Semantic, infrastructure, and certificate checks did not surface a notable pattern for this domain.",
      evidence: withEvidenceIds(fid, [
        { type: "summary", label: "Checks run", value: "Semantic, infrastructure, certificate", source: "model" },
      ]),
      whyItMatters: "Absence of findings reduces likelihood of malicious intent but is not a guarantee of safety.",
      recommendation: "Standard browsing caution still applies; re-check if the domain's behavior changes.",
    });
  }

  return findings;
}

/** Kept as one function so the graph's nameserver node always matches the DNS records panel. */
function primaryNameservers(profile: DomainProfile): [string, string] {
  return profile.usesFreeTld ? ["ns1.bulkdns-cheap.net", "ns2.bulkdns-cheap.net"] : ["ns1.cloudflare.com", "ns2.cloudflare.com"];
}

/**
 * Real backend investigations tag every node/edge with which provider
 * actually observed it (`evidence_source` — see
 * `backend/src/services/graph/builder.py`); this mirrors that same mapping
 * for the mock generator so the Node/Relationship Inspector's "Source"
 * field, the graph header's source count, and Settings → Graph's "Show
 * relationship provenance" toggle all have something real to display in
 * mock mode too, instead of silently showing "Not available"/"0 sources"
 * everywhere purely because the mock never set the field.
 */
function buildInfrastructureGraph(profile: DomainProfile, seed: number, riskCategory: RiskCategory): InfrastructureGraph {
  const domainNode: InfrastructureNode = {
    id: "node_domain",
    type: "domain",
    label: profile.domain,
    isSubject: true,
    severity: riskCategorySeverityFor(riskCategory),
    evidenceSource: "target",
  };

  const ipNode: InfrastructureNode = {
    id: "node_ip",
    type: "ip",
    label: `${(seed % 200) + 10}.${(seed % 90) + 10}.${(seed % 250) + 1}.${(seed % 254) + 1}`,
    meta: "Hosting IP",
    evidenceSource: "dns",
  };

  const asnNode: InfrastructureNode = {
    id: "node_asn",
    type: "asn",
    label: `AS${20000 + (seed % 45000)}`,
    meta: profile.usesFreeTld ? "Bulk hosting provider" : "Established hosting provider",
    evidenceSource: "asn",
  };

  const registrarNode: InfrastructureNode = {
    id: "node_registrar",
    type: "registrar",
    label: profile.usesFreeTld ? "NameCheap Discount Registrar" : "Established Domain Registrar",
    meta: "Registrar",
    evidenceSource: "rdap",
  };

  const certNode: InfrastructureNode = {
    id: "node_cert",
    type: "tls_certificate",
    label: profile.isSelfSigned ? "Self-signed certificate" : "Let's Encrypt Authority",
    meta: "TLS Certificate",
    severity: profile.isSelfSigned ? SignalSeverity.HighRisk : SignalSeverity.Info,
    evidenceSource: "certificate_transparency",
  };

  const nameserverNode: InfrastructureNode = {
    id: "node_nameserver",
    type: "nameserver",
    label: primaryNameservers(profile)[0],
    meta: "Nameserver",
    evidenceSource: "dns",
  };

  const nodes = [domainNode, ipNode, asnNode, registrarNode, certNode, nameserverNode];
  // Stable, descriptive ids — not `nextId("edge")` (which was time-based and
  // therefore never equal across two mock investigations of the same
  // domain, silently breaking the comparison feature's "unchanged" detection
  // for edges — see investigation-compare.tsx) and not fabricated-but-wrong
  // like a finding's evidence pointing at an id that doesn't actually exist.
  const edges: InfrastructureEdge[] = [
    { id: "edge_domain_resolves_ip", source: domainNode.id, target: ipNode.id, relation: "resolves_to", evidenceSource: "dns" },
    { id: "edge_ip_announced_asn", source: ipNode.id, target: asnNode.id, relation: "announced_by", evidenceSource: "asn" },
    {
      id: "edge_domain_registered_registrar",
      source: domainNode.id,
      target: registrarNode.id,
      relation: "registered_with",
      evidenceSource: "rdap",
    },
    {
      id: "edge_domain_presents_cert",
      source: domainNode.id,
      target: certNode.id,
      relation: "presents_cert",
      evidenceSource: "certificate_transparency",
    },
    {
      id: "edge_domain_delegated_nameserver",
      source: domainNode.id,
      target: nameserverNode.id,
      relation: "delegated_to",
      evidenceSource: "dns",
    },
  ];

  if (profile.hasBrandLookalike || profile.usesFreeTld) {
    const siblingCount = 2 + (seed % 3);
    for (let i = 0; i < siblingCount; i += 1) {
      const siblingId = `node_sibling_${i}`;
      nodes.push({
        id: siblingId,
        type: "domain",
        label: `${profile.domain.split(".")[0]}-${["secure", "verify", "portal", "id"][i % 4]}.${profile.usesFreeTld ? "xyz" : "com"}`,
        severity: SignalSeverity.Suspicious,
        evidenceSource: "derived-from-observation",
      });
      edges.push({
        id: `edge_cert_shares_san_${i}`,
        source: certNode.id,
        target: siblingId,
        relation: "shares_san",
        evidenceSource: "derived-from-observation",
      });
      edges.push({
        id: `edge_domain_structurally_identical_${i}`,
        source: domainNode.id,
        target: siblingId,
        relation: "structurally_identical_to",
        evidenceSource: "derived-from-observation",
      });
    }
  }

  return { nodes, edges };
}

function buildCertificate(profile: DomainProfile): CertificateInfo {
  return {
    issuer: profile.isSelfSigned ? "Self-signed" : "Let's Encrypt Authority X3",
    subject: profile.domain,
    validFrom: "2026-05-01",
    validTo: "2026-08-01",
    serialNumber: `${hashString(profile.domain).toString(16).slice(0, 12).toUpperCase()}`,
    isSelfSigned: profile.isSelfSigned,
    daysUntilExpiry: profile.isSelfSigned ? 4 : 74,
  };
}

function buildDnsRecords(profile: DomainProfile, seed: number): DnsRecord[] {
  const [ns1, ns2] = primaryNameservers(profile);
  return [
    { type: "A", value: `${(seed % 200) + 10}.${(seed % 90) + 10}.${(seed % 250) + 1}.${(seed % 254) + 1}`, ttl: 300 },
    { type: "NS", value: ns1, ttl: 3600 },
    { type: "NS", value: ns2, ttl: 3600 },
    { type: "MX", value: profile.usesFreeTld ? "mail.bulkdns-cheap.net" : "aspmx.l.google.com", ttl: 3600 },
    { type: "TXT", value: "v=spf1 -all", ttl: 3600 },
  ];
}

function buildRelatedDomains(profile: DomainProfile, seed: number): RelatedDomain[] {
  if (!profile.hasBrandLookalike && !profile.usesFreeTld) {
    return [];
  }
  const base = profile.domain.split(".")[0];
  const suffixes = ["secure", "verify", "portal", "id", "support"];
  const count = 2 + (seed % 3);
  return Array.from({ length: count }, (_, i) => ({
    domain: `${base}-${suffixes[i % suffixes.length]}.${profile.usesFreeTld ? "xyz" : "com"}`,
    relation: "structurally_identical_to" as const,
    riskCategory: i % 2 === 0 ? RiskCategory.HighRisk : RiskCategory.Suspicious,
  }));
}

function buildInfrastructureSummary(profile: DomainProfile, seed: number): InvestigationSummary {
  const registeredDate = new Date();
  registeredDate.setUTCDate(registeredDate.getUTCDate() - profile.domainAgeDays);

  return {
    registrar: profile.usesFreeTld ? "NameCheap Discount Registrar" : "Established Domain Registrar, LLC",
    registeredOn: registeredDate.toISOString().slice(0, 10),
    domainAgeDays: profile.domainAgeDays,
    ipAddress: `${(seed % 200) + 10}.${(seed % 90) + 10}.${(seed % 250) + 1}.${(seed % 254) + 1}`,
    asn: `AS${20000 + (seed % 45000)}`,
    asnOrganization: profile.usesFreeTld ? "Bulk Hosting Networks Ltd." : "Established Cloud Provider, Inc.",
    country: profile.usesFreeTld ? "SC" : "US",
    hostingProvider: profile.usesFreeTld ? "Anonymized Bulk Hosting" : "Major Cloud Provider",
  };
}

function buildSummaryText(profile: DomainProfile, riskCategory: RiskCategory): string {
  switch (riskCategory) {
    case RiskCategory.Critical:
      return `${profile.domain} exhibits strong, corroborated indicators of active phishing infrastructure, including brand impersonation and newly provisioned hosting.`;
    case RiskCategory.HighRisk:
      return `${profile.domain} shows multiple concerning signals across URL semantics and infrastructure that are commonly associated with phishing campaigns.`;
    case RiskCategory.Suspicious:
      return `${profile.domain} has a small number of signals that warrant caution, though no single indicator is conclusive on its own.`;
    case RiskCategory.Guarded:
      return `${profile.domain} shows minor signals worth noting, but nothing that individually or collectively points to malicious intent.`;
    default:
      return `${profile.domain} was not associated with meaningful semantic or infrastructure risk indicators at the time of analysis.`;
  }
}

/**
 * Deterministically generates a full mock InvestigationResult for any URL.
 * Same input URL always produces the same output, which keeps demos and
 * screenshots stable.
 */
export function generateMockInvestigation(rawUrl: string): InvestigationResult {
  const domain = extractHostnameGuess(rawUrl);
  const seed = hashString(domain);
  const profile = buildProfile(domain, seed);
  const riskCategory = riskCategoryFromScore(profile.score);
  const classification = classifyProfile(profile);
  const now = new Date().toISOString();

  const relatedDomains = buildRelatedDomains(profile, seed);
  const relatedDomainsTotal =
    relatedDomains.length === 0 ? seed % 4 : relatedDomains.length + 3 + (seed % 12);
  const suspiciousNeighborsCount =
    relatedDomains.length === 0
      ? 0
      : Math.min(
          relatedDomainsTotal,
          relatedDomains.filter((d) => d.riskCategory !== RiskCategory.Low).length + (seed % 5),
        );

  const infrastructureGraph = buildInfrastructureGraph(profile, seed, riskCategory);

  const result: InvestigationResult = {
    id: nextId("inv"),
    url: rawUrl,
    domain,
    status: InvestigationStatus.Completed,
    classification,
    riskCategory,
    riskScore: profile.score,
    modelConfidence: Math.min(97, 62 + (seed % 33)),
    evidenceCoverage: Math.min(100, 55 + (seed % 40)),
    semanticScore: clamp(profile.score + ((seed % 21) - 10), 0, 100),
    graphSignal: clamp(profile.score + (((seed >> 3) % 21) - 10), 0, 100),
    graphContextStrength: graphContextStrengthFor(profile),
    submittedAt: now,
    completedAt: now,
    summary: buildSummaryText(profile, riskCategory),
    infrastructure: buildInfrastructureSummary(profile, seed),
    findings: buildFindings(profile, relatedDomains.map((d) => d.domain)),
    semanticSignals: buildSemanticSignals(profile, seed),
    infrastructureSignals: buildInfrastructureSignals(profile, seed),
    reasons: buildReasons(profile),
    infrastructureGraph,
    certificate: buildCertificate(profile),
    dnsRecords: buildDnsRecords(profile, seed),
    relatedDomains,
    relatedDomainsTotal,
    suspiciousNeighborsCount,
    isMock: true,
    // Every field in this generator is fabricated, so the evidence can
    // never be reported as observed — see `EnrichmentProvenance`.
    enrichmentProvenance: EnrichmentProvenance.Simulated,
    diagnostics: buildDiagnostics(seed, infrastructureGraph),
  };

  return result;
}

/**
 * Mock provider timing — fabricated, deterministically, same as the rest of
 * this generator; the real diagnostics come from
 * `backend/src/domain/investigation/diagnostics.py`'s actually-measured
 * equivalent. `modelLatencyStatus` stays honestly `"not_deployed"` even in
 * mock mode — no build of this product has a real detection model wired in.
 */
function buildDiagnostics(seed: number, graph: InfrastructureGraph): InvestigationDiagnostics {
  const providerNames = ["dns", "rdap", "certificate_transparency", "asn"] as const;
  return {
    providers: providerNames.map((provider, index) => ({
      provider,
      success: true,
      durationMs: 8 + ((seed >> (index * 3)) % 140),
    })),
    graphConstructionDurationMs: 1 + (seed % 6),
    totalDurationMs: 60 + (seed % 220),
    graphNodeCount: graph.nodes.length,
    graphEdgeCount: graph.edges.length,
    modelLatencyStatus: "not_deployed",
  };
}

/**
 * Validates a generated result against `investigationResultSchema` and
 * returns it unchanged. Throws if the mock generator ever drifts from the
 * contract a real backend would need to satisfy — a cheap, always-on check
 * that the two stay honest with each other.
 */
export function generateAndValidateMockInvestigation(rawUrl: string): InvestigationResult {
  const result = generateMockInvestigation(rawUrl);
  investigationResultSchema.parse(result);
  return result;
}

/** Canonical example URLs covering the three classification categories, used on the landing page and in demos. */
export const PHISHING_EXAMPLE_URL = "https://secure-paypal-verify-account.xyz/login";
export const SUSPICIOUS_EXAMPLE_URL = "https://account-security-check.com/session";
export const LEGITIMATE_EXAMPLE_URL = "https://www.wikipedia.org";

export const EXAMPLE_URLS: string[] = [
  PHISHING_EXAMPLE_URL,
  SUSPICIOUS_EXAMPLE_URL,
  LEGITIMATE_EXAMPLE_URL,
  "https://github.com",
];
