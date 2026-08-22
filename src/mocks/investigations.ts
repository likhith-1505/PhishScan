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
  EvidenceProvenance,
  EvidenceSource,
} from "@/types/investigation";
import {
  CertificateFixture,
  DomainFixture,
  certificateIssuer,
  resolveDomainFixture,
} from "@/mocks/domain-fixtures";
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
  /**
   * The one coherent infrastructure story for this target. Every builder
   * below reads it rather than re-deriving its own values — the previous
   * version computed the IP from `(seed % 200) + 10 ...` in three separate
   * functions and the ASN in two, which agreed only by coincidence of using
   * the same formula, and disagreed with the backend entirely.
   */
  fixture: DomainFixture;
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

  const isSelfSigned = usesFreeTld && seed % 3 === 0;
  const fixture = resolveDomainFixture(domain, {
    isSuspicious: hasLookalike || usesFreeTld || hasKeyword,
    domainAgeDays,
    isSelfSigned,
  });

  return {
    domain,
    score,
    hasBrandLookalike: hasLookalike,
    hasSuspiciousKeyword: hasKeyword,
    usesFreeTld,
    // A named fixture knows the domain's real age; the generated path keeps
    // the seeded one. Reading it back from the fixture is what stops the
    // "domain age" shown in Technical Analysis disagreeing with the
    // registration date shown next to it.
    domainAgeDays: fixture.domainAgeDays,
    isSelfSigned: fixture.certificate.isSelfSigned,
    fixture,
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

/** Simulated provenance for one evidence category — every node and edge this
 * generator produces is fabricated, and says so. */
function simulated(source: EvidenceSource, observedAt: string): EvidenceProvenance {
  return { source, status: "simulated", provider: `mock_${source === "live_tls" ? "tls" : source}`, observedAt };
}

/** Computed from other simulated facts rather than reported by any provider. */
function derived(observedAt: string): EvidenceProvenance {
  return { source: "derived-from-observation", status: "derived", observedAt };
}

function isoDaysAgo(days: number): string {
  const date = new Date();
  date.setUTCDate(date.getUTCDate() - days);
  return date.toISOString();
}

function certificateInfoFrom(certificate: CertificateFixture): CertificateInfo {
  const validFrom = new Date(isoDaysAgo(certificate.daysSinceIssued));
  const validTo = new Date(validFrom);
  validTo.setUTCDate(validTo.getUTCDate() + certificate.validityDays);
  return {
    issuer: certificateIssuer(certificate),
    subject: certificate.subjectCommonName,
    validFrom: validFrom.toISOString(),
    validTo: validTo.toISOString(),
    // Derived from the certificate's own identity, so the same certificate
    // always carries the same serial wherever it surfaces and two different
    // certificates never share one.
    serialNumber: hashString(`${certificateIssuer(certificate)}|${certificate.subjectCommonName}|${certificate.daysSinceIssued}`)
      .toString(16)
      .padStart(12, "0")
      .slice(0, 12)
      .toUpperCase(),
    isSelfSigned: certificate.isSelfSigned,
    daysUntilExpiry: Math.round((validTo.getTime() - Date.now()) / 86_400_000),
  };
}

/**
 * Built from the target's own `DomainFixture`, so the graph, the DNS records
 * panel, Technical Analysis and the report all describe one domain. Nodes
 * exist only for facts the fixture actually carries, and relationships only
 * between nodes that exist — the node and relationship counts the UI shows
 * are therefore whatever this produces, never a fixed pair of numbers.
 *
 * Every node and edge carries `simulated` provenance: real backend
 * investigations tag each one with the provider that actually observed it
 * (see `backend/src/services/graph/builder.py`), and this generator has to
 * be equally explicit that nothing here was observed at all.
 */
function buildInfrastructureGraph(profile: DomainProfile, seed: number, riskCategory: RiskCategory): InfrastructureGraph {
  const { fixture } = profile;
  const observedAt = new Date().toISOString();
  const certObservedAt = isoDaysAgo(fixture.certificate.daysSinceIssued);
  const ctObservedAt = isoDaysAgo(fixture.ctCertificate.daysSinceIssued);

  const domainNode: InfrastructureNode = {
    id: "node_domain",
    type: "domain",
    label: profile.domain,
    isSubject: true,
    severity: riskCategorySeverityFor(riskCategory),
    provenance: { source: "target", status: "simulated", observedAt },
    evidenceSource: "target",
  };

  const nodes: InfrastructureNode[] = [domainNode];
  const edges: InfrastructureEdge[] = [];

  fixture.ipAddresses.forEach((address, index) => {
    const id = `node_ip_${index}`;
    nodes.push({
      id,
      type: "ip",
      label: address,
      meta: "Hosting IP",
      provenance: simulated("dns", observedAt),
      evidenceSource: "dns",
    });
    edges.push({
      id: `edge_domain_resolves_${index}`,
      source: domainNode.id,
      target: id,
      relation: "resolves_to",
      provenance: simulated("dns", observedAt),
      evidenceSource: "dns",
    });
  });

  // Only the first address, matching how a real ASN lookup runs against one
  // address rather than the whole record set.
  if (fixture.ipAddresses.length > 0) {
    nodes.push({
      id: "node_asn",
      type: "asn",
      label: fixture.asn,
      meta: fixture.asnOrganization,
      provenance: simulated("asn", observedAt),
      evidenceSource: "asn",
    });
    edges.push({
      id: "edge_ip_announced_asn",
      source: "node_ip_0",
      target: "node_asn",
      relation: "announced_by",
      provenance: simulated("asn", observedAt),
      evidenceSource: "asn",
    });
  }

  nodes.push({
    id: "node_registrar",
    type: "registrar",
    label: fixture.registrar,
    meta: "Registrar",
    provenance: simulated("rdap", observedAt),
    evidenceSource: "rdap",
  });
  edges.push({
    id: "edge_domain_registered_registrar",
    source: domainNode.id,
    target: "node_registrar",
    relation: "registered_with",
    provenance: simulated("rdap", observedAt),
    evidenceSource: "rdap",
  });

  fixture.nameservers.forEach((nameserver, index) => {
    const id = `node_nameserver_${index}`;
    nodes.push({
      id,
      type: "nameserver",
      label: nameserver,
      meta: "Nameserver",
      provenance: simulated("dns", observedAt),
      evidenceSource: "dns",
    });
    edges.push({
      id: `edge_domain_delegated_${index}`,
      source: domainNode.id,
      target: id,
      relation: "delegated_to",
      provenance: simulated("dns", observedAt),
      evidenceSource: "dns",
    });
  });

  // The certificate being served, and the certificate a CT log recorded, are
  // separate nodes reached by separate relationships. They are the same
  // certificate for most domains and deliberately differ for some — a domain
  // serving a self-signed certificate has a CT history that cannot include
  // it. Promoting one into the other is the defect this split prevents.
  const liveCert = certificateInfoFrom(fixture.certificate);
  nodes.push({
    id: "node_cert_live",
    type: "tls_certificate",
    label: liveCert.issuer,
    meta: "Live TLS certificate",
    severity: fixture.certificate.isSelfSigned ? SignalSeverity.HighRisk : SignalSeverity.Info,
    provenance: simulated("live_tls", certObservedAt),
    evidenceSource: "live_tls",
    sanCount: fixture.certificate.sanNames.length,
    peerAddress: fixture.ipAddresses[0],
    negotiatedProtocol: "TLSv1.3",
  });
  edges.push({
    id: "edge_domain_presents_cert",
    source: domainNode.id,
    target: "node_cert_live",
    relation: "presents_cert",
    provenance: simulated("live_tls", certObservedAt),
    evidenceSource: "live_tls",
  });

  const ctCert = certificateInfoFrom(fixture.ctCertificate);
  if (ctCert.serialNumber !== liveCert.serialNumber) {
    nodes.push({
      id: "node_cert_ct",
      type: "tls_certificate",
      label: ctCert.issuer,
      meta: "Certificate transparency record",
      severity: SignalSeverity.Info,
      provenance: simulated("certificate_transparency", ctObservedAt),
      evidenceSource: "certificate_transparency",
      sanCount: fixture.ctCertificate.sanNames.length,
    });
    edges.push({
      id: "edge_domain_observed_in_ct",
      source: domainNode.id,
      target: "node_cert_ct",
      relation: "observed_in_ct",
      provenance: simulated("certificate_transparency", ctObservedAt),
      evidenceSource: "certificate_transparency",
    });
  } else {
    // The same certificate, seen both ways: one node, both relationships.
    edges.push({
      id: "edge_domain_observed_in_ct",
      source: domainNode.id,
      target: "node_cert_live",
      relation: "observed_in_ct",
      provenance: simulated("certificate_transparency", ctObservedAt),
      evidenceSource: "certificate_transparency",
    });
  }

  // Siblings come from the certificate's own SAN list, which is what makes
  // them evidence rather than decoration.
  siblingDomains(profile).forEach((sibling, index) => {
    const siblingId = `node_sibling_${index}`;
    nodes.push({
      id: siblingId,
      type: "domain",
      label: sibling,
      // No severity — the same correction made in the backend's graph builder.
      // Appearing in a certificate's SAN list says nothing about a domain, and
      // marking these suspicious drove the graph score to its ceiling for any
      // organisation serving several hostnames from one certificate.
      provenance: simulated("certificate_transparency", certObservedAt),
      evidenceSource: "certificate_transparency",
    });
    edges.push({
      id: `edge_cert_shares_san_${index}`,
      source: "node_cert_live",
      target: siblingId,
      relation: "shares_san",
      provenance: simulated("certificate_transparency", certObservedAt),
      evidenceSource: "certificate_transparency",
    });
    edges.push({
      id: `edge_domain_structurally_identical_${index}`,
      source: domainNode.id,
      target: siblingId,
      relation: "structurally_identical_to",
      provenance: derived(certObservedAt),
      evidenceSource: "derived-from-observation",
    });
  });

  return { nodes, edges };
}

/**
 * The other domains this target's certificate covers. One function, so the
 * graph's sibling nodes, the Related Domains panel and the suspicious-
 * neighbour count are all counting the same set rather than three
 * independently-generated ones.
 */
function siblingDomains(profile: DomainProfile): string[] {
  const { fixture } = profile;
  if (fixture.relatedDomains.length > 0) return fixture.relatedDomains;
  const fromSans = fixture.certificate.sanNames.filter(
    (name) => name !== profile.domain && !name.startsWith("*.") && name !== `www.${profile.domain}`,
  );
  return fromSans;
}

/** The certificate the target is serving — the one the graph, Technical Analysis, the timeline and the report all show. */
function buildCertificate(profile: DomainProfile): CertificateInfo {
  return certificateInfoFrom(profile.fixture.certificate);
}

/** The most recent certificate a CT log recorded. Routinely a different certificate from the one above. */
function buildCertificateTransparencyCertificate(profile: DomainProfile): CertificateInfo {
  return certificateInfoFrom(profile.fixture.ctCertificate);
}

function buildDnsRecords(profile: DomainProfile): DnsRecord[] {
  const { fixture } = profile;
  return [
    ...fixture.ipAddresses.map((value) => ({ type: "A" as const, value, ttl: 300 })),
    ...fixture.nameservers.map((value) => ({ type: "NS" as const, value, ttl: 3600 })),
    ...fixture.mailHosts.map((value) => ({ type: "MX" as const, value, ttl: 3600 })),
    ...fixture.txtRecords.map((value) => ({ type: "TXT" as const, value, ttl: 3600 })),
  ];
}

/**
 * Exactly the siblings the graph builds nodes for — `siblingDomains` is the
 * single source. Generating this list separately is what let the Related
 * Domains panel and the graph disagree about how many neighbours a target
 * had.
 */
function buildRelatedDomains(profile: DomainProfile): RelatedDomain[] {
  const suspicious = profile.hasBrandLookalike || profile.usesFreeTld || profile.hasSuspiciousKeyword;
  return siblingDomains(profile).map((domain, index) => ({
    domain,
    relation: "structurally_identical_to" as const,
    riskCategory: suspicious
      ? index % 2 === 0
        ? RiskCategory.HighRisk
        : RiskCategory.Suspicious
      : RiskCategory.Low,
  }));
}

/** Every field read straight off the fixture, so the summary strip, the graph and the DNS panel cannot disagree. */
function buildInfrastructureSummary(profile: DomainProfile): InvestigationSummary {
  const { fixture } = profile;
  return {
    registrar: fixture.registrar,
    registeredOn: isoDaysAgo(fixture.domainAgeDays).slice(0, 10),
    domainAgeDays: fixture.domainAgeDays,
    ipAddress: fixture.ipAddresses[0],
    asn: fixture.asn,
    asnOrganization: fixture.asnOrganization,
    country: fixture.asnCountry,
    hostingProvider: fixture.asnOrganization,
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

  const relatedDomains = buildRelatedDomains(profile);
  // Counted, not invented. These used to be `relatedDomains.length + 3 + (seed % 12)`
  // and a similarly padded neighbour count, so the number the UI reported was
  // reliably larger than the list it was reporting on — the same class of
  // inconsistency as a node count that disagrees with the graph.
  const relatedDomainsTotal = relatedDomains.length;
  const suspiciousNeighborsCount = relatedDomains.filter((d) => d.riskCategory !== RiskCategory.Low).length;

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
    // Calculated from which evidence categories this investigation actually
    // has, using the same equal-fifths weighting the backend applies (see
    // `_evidence_coverage` in services/investigation/orchestrator.py) — not a
    // number pulled from the seed.
    evidenceCoverage: buildEvidenceCoverage(profile),
    semanticScore: clamp(profile.score + ((seed % 21) - 10), 0, 100),
    graphSignal: clamp(profile.score + (((seed >> 3) % 21) - 10), 0, 100),
    graphContextStrength: graphContextStrengthFor(profile),
    submittedAt: now,
    completedAt: now,
    summary: buildSummaryText(profile, riskCategory),
    infrastructure: buildInfrastructureSummary(profile),
    findings: buildFindings(profile, relatedDomains.map((d) => d.domain)),
    semanticSignals: buildSemanticSignals(profile, seed),
    infrastructureSignals: buildInfrastructureSignals(profile, seed),
    reasons: buildReasons(profile),
    infrastructureGraph,
    certificate: buildCertificate(profile),
    certificateTransparencyCertificate: buildCertificateTransparencyCertificate(profile),
    dnsRecords: buildDnsRecords(profile),
    relatedDomains,
    relatedDomainsTotal,
    suspiciousNeighborsCount,
    isMock: true,
    // Every field in this generator is fabricated, so the evidence can
    // never be reported as observed — see `EnrichmentProvenance`.
    enrichmentProvenance: EnrichmentProvenance.Simulated,
    diagnostics: buildDiagnostics(seed, infrastructureGraph, profile),
  };

  return result;
}

/**
 * How much of the possible evidence picture this investigation has, 0-100.
 * One fifth per provider category, matching the backend's weighting exactly,
 * so the same target reports the same coverage in either mode.
 */
function buildEvidenceCoverage(profile: DomainProfile): number {
  const { fixture } = profile;
  const present = [
    fixture.ipAddresses.length > 0 || fixture.nameservers.length > 0, // DNS
    Boolean(fixture.registrar), // RDAP
    true, // certificate transparency — the fixture always carries a CT record
    true, // live TLS — the fixture always carries a served certificate
    fixture.ipAddresses.length > 0, // ASN, which needs an address to look up
  ];
  return (present.filter(Boolean).length / present.length) * 100;
}

/**
 * Mock provider timing — fabricated, deterministically, same as the rest of
 * this generator; the real diagnostics come from
 * `backend/src/domain/investigation/diagnostics.py`'s actually-measured
 * equivalent. `modelLatencyStatus` stays honestly `"not_deployed"` even in
 * mock mode — no build of this product has a real detection model wired in.
 */
function buildDiagnostics(seed: number, graph: InfrastructureGraph, profile: DomainProfile): InvestigationDiagnostics {
  const { fixture } = profile;
  // Counted from the fixture this investigation actually used, so the record
  // counts the UI shows match the records it shows.
  const recordCounts: Record<string, number> = {
    dns: fixture.ipAddresses.length + fixture.nameservers.length + fixture.mailHosts.length + fixture.txtRecords.length,
    rdap: 1,
    certificate_transparency: 1,
    live_tls: 1,
    asn: fixture.ipAddresses.length > 0 ? 1 : 0,
  };
  const providerNames = ["dns", "rdap", "certificate_transparency", "live_tls", "asn"] as const;
  return {
    providers: providerNames.map((provider, index) => ({
      provider,
      // `simulated`, never `ok`: nothing was contacted, so the timing beside
      // it describes a function call rather than a provider round-trip.
      // Claiming `ok` here is what made a client-side generator's output
      // indistinguishable from a real enrichment run.
      status: "simulated" as const,
      success: true,
      durationMs: 8 + ((seed >> (index * 3)) % 140),
      recordCount: recordCounts[provider],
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
