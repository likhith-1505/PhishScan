import {
  Classification,
  GraphContextStrength,
  InvestigationResult,
  InvestigationStatus,
  RiskCategory,
  SignalCategory,
  SignalSeverity,
  EvidenceProvenance,
  EvidenceSource,
  Severity,
  EnrichmentProvenance,
} from "@/types/investigation";
import { investigationResultSchema } from "@/types/schemas";

/**
 * ONE hand-crafted, deterministic demonstration investigation — richer than
 * anything `generateAndValidateMockInvestigation` produces (that generator
 * intentionally builds exactly one IP/nameserver/etc. node per investigation;
 * this is a fixed object instead, the same way `mocks/hero-graph.ts` is a
 * fixed graph rather than a generated one), so a reviewer or a demo session
 * can look at one realistic, fully-populated case without depending on
 * hash-seeded randomness.
 *
 * Reachable only through `MockInvestigationService`'s special-cased id/URL
 * (see that file) — never inserted into the mock service's own investigation
 * history store, so it can never appear mixed into real investigation
 * history. `DEMO_INVESTIGATION_ID` is checked by `InvestigationHeader` (and
 * anywhere else that needs it) purely as a frontend id comparison — no wire
 * schema field was added for this, since inventing one would be an
 * unjustified contract change for what a plain id check already solves.
 *
 * MOCK DATA ONLY — same discipline as the rest of `mocks/`: nothing here is
 * real threat intelligence.
 */
/**
 * Provenance for the demo's hand-authored graph. Every entry is invented —
 * the demo exists to show what a fully-populated investigation looks like —
 * so all of it is `simulated`, and the header badges the whole result as
 * "Demo data" on top of that.
 */
function demoProvenance(source: EvidenceSource, observedAt: string): EvidenceProvenance {
  return {
    source,
    status: source === "derived-from-observation" ? "derived" : "simulated",
    provider: source === "target" || source === "derived-from-observation" ? undefined : `mock_${source === "live_tls" ? "tls" : source}`,
    observedAt,
  };
}

export const DEMO_INVESTIGATION_ID = "demo-investigation-2024";
export const DEMO_INVESTIGATION_URL = "https://accounts-secure-verify.paypal-billing-update.com/signin";

const SUBMITTED_AT = "2024-11-02T14:23:07.000Z";
const COMPLETED_AT = "2024-11-02T14:23:15.412Z";
const REGISTERED_ON = "2024-10-29T09:12:00.000Z";
const CERT_ISSUED = "2024-10-29T11:47:00.000Z";
const DNS_OBSERVED = "2024-11-02T14:23:09.000Z";
const RDAP_OBSERVED = "2024-11-02T14:23:10.000Z";
const ASN_OBSERVED = "2024-11-02T14:23:11.000Z";
const CT_OBSERVED = "2024-11-02T14:23:12.000Z";

const demoInvestigationDraft: InvestigationResult = {
  id: DEMO_INVESTIGATION_ID,
  url: DEMO_INVESTIGATION_URL,
  domain: "accounts-secure-verify.paypal-billing-update.com",
  status: InvestigationStatus.Completed,
  classification: Classification.Phishing,
  riskCategory: RiskCategory.Critical,
  riskScore: 94,
  modelConfidence: 88,
  evidenceCoverage: 92,
  semanticScore: 91,
  graphSignal: 89,
  graphContextStrength: GraphContextStrength.Rich,
  submittedAt: SUBMITTED_AT,
  completedAt: COMPLETED_AT,
  summary:
    "accounts-secure-verify.paypal-billing-update.com exhibits strong, corroborated indicators of active phishing infrastructure: brand impersonation in the hostname, a domain registered three days before this submission, a self-signed certificate shared with two structurally similar sibling domains, and bulk hosting on a network with a history of abuse reports.",
  infrastructure: {
    registrar: "NameSilo Discount Registrations LLC",
    registeredOn: REGISTERED_ON,
    domainAgeDays: 4,
    ipAddress: "185.220.101.47",
    asn: "AS49877",
    asnOrganization: "Hostinger Bulk Hosting Ltd.",
    country: "LT",
    hostingProvider: "Hostinger Bulk Hosting Ltd.",
  },
  findings: [
    {
      id: "FS-101",
      severity: Severity.Critical,
      title: "Brand Impersonation Pattern",
      description:
        "The hostname incorporates the well-known brand \"paypal\" with no ownership relationship, structured to resemble a billing-update flow.",
      evidence: [
        {
          id: "FS-101-EV-1",
          type: "hostname",
          label: "Hostname",
          value: "accounts-secure-verify.paypal-billing-update.com",
          source: "url_semantics",
          entityId: "demo_node_domain",
        },
        {
          id: "FS-101-EV-2",
          type: "matched_brand_token",
          label: "Matched brand token",
          value: "paypal",
          source: "url_semantics",
        },
      ],
      whyItMatters:
        "Brand impersonation in the hostname is the single strongest predictor of credential-phishing intent across observed campaigns.",
      recommendation: "Do not enter credentials on this domain. Verify the brand's URL directly from a bookmark or search.",
    },
    {
      id: "FS-102",
      severity: Severity.High,
      title: "Recently Registered Domain",
      description: "This domain was registered 4 day(s) ago, placing it well inside the window most associated with short-lived phishing infrastructure.",
      evidence: [
        {
          id: "FS-102-EV-1",
          type: "domain_age",
          label: "Domain age",
          value: "4 days",
          source: "rdap",
          observedAt: RDAP_OBSERVED,
          entityId: "demo_node_domain",
        },
      ],
      whyItMatters: "Domains used in active phishing campaigns are disproportionately new, often registered within days of use.",
      recommendation: "Treat new domains requesting credentials or payment information with elevated caution.",
    },
    {
      id: "FS-103",
      severity: Severity.High,
      title: "Structurally Similar Domain Cluster",
      description: "This domain shares certificate infrastructure with 2 other recently observed domains that follow the same naming pattern.",
      evidence: [
        {
          id: "FS-103-EV-1",
          type: "related_domain",
          label: "Related domain 1",
          value: "paypal-billing-update-secure.com",
          source: "derived-from-observation",
          entityId: "demo_node_sibling_1",
          relationshipId: "demo_edge_structural_1",
          observedAt: CT_OBSERVED,
        },
        {
          id: "FS-103-EV-2",
          type: "related_domain",
          label: "Related domain 2",
          value: "verify-paypal-account-center.com",
          source: "derived-from-observation",
          entityId: "demo_node_sibling_2",
          relationshipId: "demo_edge_structural_2",
          observedAt: CT_OBSERVED,
        },
      ],
      whyItMatters: "Domains that share infrastructure with a cluster of similarly-named domains are frequently provisioned by the same operator.",
      recommendation: "Investigate the related domains for the same infrastructure pattern before trusting any of them.",
    },
    {
      id: "FS-104",
      severity: Severity.Medium,
      title: "Self-Signed TLS Certificate",
      description: "The site's TLS certificate is self-signed rather than issued by a recognized public certificate authority.",
      evidence: [
        {
          id: "FS-104-EV-1",
          type: "certificate_issuer",
          label: "Certificate issuer",
          value: "accounts-secure-verify.paypal-billing-update.com",
          source: "certificate_transparency",
          observedAt: CT_OBSERVED,
          entityId: "demo_node_cert",
          relationshipId: "demo_edge_presents_cert",
        },
      ],
      whyItMatters: "A self-signed certificate on a domain claiming to be a payment provider is inconsistent with how the real brand operates.",
      recommendation: "Treat the connection as untrusted; a legitimate payment provider would present a publicly-issued certificate.",
    },
  ],
  semanticSignals: [
    {
      id: "sem-1",
      category: SignalCategory.UrlSemantics,
      label: "Brand impersonation pattern",
      description: "Hostname embeds a recognized brand token alongside credential-related wording.",
      severity: SignalSeverity.Critical,
      detail: "paypal-billing-update",
    },
    {
      id: "sem-2",
      category: SignalCategory.UrlSemantics,
      label: "Credential-harvesting keyword",
      description: "Path segment matches common account-verification phishing lures.",
      severity: SignalSeverity.HighRisk,
      detail: "/signin",
    },
    {
      id: "sem-3",
      category: SignalCategory.UrlSemantics,
      label: "Subdomain depth",
      description: "Hostname uses an unusually deep subdomain structure to obscure the registrable domain.",
      severity: SignalSeverity.Suspicious,
    },
  ],
  infrastructureSignals: [
    {
      id: "infra-1",
      category: SignalCategory.Infrastructure,
      label: "Bulk hosting network",
      description: "Hosting ASN has a disproportionate share of previously reported abusive domains.",
      severity: SignalSeverity.HighRisk,
      detail: "AS49877",
    },
    {
      id: "infra-2",
      category: SignalCategory.Certificate,
      label: "Self-signed certificate",
      description: "Certificate is not issued by a recognized public certificate authority.",
      severity: SignalSeverity.Suspicious,
    },
    {
      id: "infra-3",
      category: SignalCategory.Dns,
      label: "Recently delegated nameservers",
      description: "Both nameservers were delegated at registration time, consistent with a freshly provisioned domain.",
      severity: SignalSeverity.Suspicious,
    },
  ],
  reasons: [
    {
      id: "reason-1",
      label: "Impersonates a recognized brand",
      description: "The hostname is designed to visually resemble a trusted organization's domain.",
      severity: SignalSeverity.Critical,
      weight: 0.38,
    },
    {
      id: "reason-2",
      label: "Newly registered domain",
      description: "Registered 4 days before this investigation.",
      severity: SignalSeverity.HighRisk,
      weight: 0.24,
    },
    {
      id: "reason-3",
      label: "Structurally similar domain cluster",
      description: "Shares certificate infrastructure with 2 other similarly-named domains.",
      severity: SignalSeverity.HighRisk,
      weight: 0.22,
    },
    {
      id: "reason-4",
      label: "Self-signed certificate",
      description: "No public certificate authority backs this connection.",
      severity: SignalSeverity.Suspicious,
      weight: 0.16,
    },
  ],
  infrastructureGraph: {
    nodes: [
      {
        id: "demo_node_domain",
        type: "domain",
        label: "accounts-secure-verify.paypal-billing-update.com",
        isSubject: true,
        severity: SignalSeverity.Critical,
        provenance: demoProvenance("target", SUBMITTED_AT),
        evidenceSource: "target",
        firstSeen: SUBMITTED_AT,
      },
      {
        id: "demo_node_ip_1",
        type: "ip",
        label: "185.220.101.47",
        meta: "Hosting IP (primary)",
        provenance: demoProvenance("dns", DNS_OBSERVED),
        evidenceSource: "dns",
        firstSeen: DNS_OBSERVED,
      },
      {
        id: "demo_node_ip_2",
        type: "ip",
        label: "185.220.101.52",
        meta: "Hosting IP (secondary, load-balanced)",
        provenance: demoProvenance("dns", DNS_OBSERVED),
        evidenceSource: "dns",
        firstSeen: DNS_OBSERVED,
      },
      {
        id: "demo_node_asn",
        type: "asn",
        label: "AS49877",
        meta: "Hostinger Bulk Hosting Ltd.",
        provenance: demoProvenance("asn", ASN_OBSERVED),
        evidenceSource: "asn",
        firstSeen: ASN_OBSERVED,
      },
      {
        id: "demo_node_registrar",
        type: "registrar",
        label: "NameSilo Discount Registrations LLC",
        meta: "Registrar",
        provenance: demoProvenance("rdap", RDAP_OBSERVED),
        evidenceSource: "rdap",
        firstSeen: RDAP_OBSERVED,
      },
      {
        id: "demo_node_nameserver_1",
        type: "nameserver",
        label: "ns1.bulkdns-cheap.net",
        meta: "Nameserver",
        provenance: demoProvenance("dns", DNS_OBSERVED),
        evidenceSource: "dns",
        firstSeen: DNS_OBSERVED,
      },
      {
        id: "demo_node_nameserver_2",
        type: "nameserver",
        label: "ns2.bulkdns-cheap.net",
        meta: "Nameserver",
        provenance: demoProvenance("dns", DNS_OBSERVED),
        evidenceSource: "dns",
        firstSeen: DNS_OBSERVED,
      },
      {
        id: "demo_node_cert",
        type: "tls_certificate",
        label: "accounts-secure-verify.paypal-billing-update.com",
        meta: "Self-signed certificate",
        severity: SignalSeverity.Suspicious,
        provenance: demoProvenance("certificate_transparency", CERT_ISSUED),
        evidenceSource: "certificate_transparency",
        firstSeen: CERT_ISSUED,
        certificateId: "crt.sh/9284710325",
        sanCount: 3,
      },
      {
        id: "demo_node_sibling_1",
        type: "domain",
        label: "paypal-billing-update-secure.com",
        severity: SignalSeverity.Suspicious,
        provenance: demoProvenance("derived-from-observation", CT_OBSERVED),
        evidenceSource: "derived-from-observation",
        firstSeen: CT_OBSERVED,
      },
      {
        id: "demo_node_sibling_2",
        type: "domain",
        label: "verify-paypal-account-center.com",
        severity: SignalSeverity.HighRisk,
        provenance: demoProvenance("derived-from-observation", CT_OBSERVED),
        evidenceSource: "derived-from-observation",
        firstSeen: CT_OBSERVED,
      },
    ],
    edges: [
      {
        id: "demo_edge_resolves_1",
        source: "demo_node_domain",
        target: "demo_node_ip_1",
        relation: "resolves_to",
        provenance: demoProvenance("dns", DNS_OBSERVED),
        evidenceSource: "dns",
        firstSeen: DNS_OBSERVED,
      },
      {
        id: "demo_edge_resolves_2",
        source: "demo_node_domain",
        target: "demo_node_ip_2",
        relation: "resolves_to",
        provenance: demoProvenance("dns", DNS_OBSERVED),
        evidenceSource: "dns",
        firstSeen: DNS_OBSERVED,
      },
      {
        id: "demo_edge_announced_1",
        source: "demo_node_ip_1",
        target: "demo_node_asn",
        relation: "announced_by",
        provenance: demoProvenance("asn", ASN_OBSERVED),
        evidenceSource: "asn",
        firstSeen: ASN_OBSERVED,
      },
      {
        id: "demo_edge_announced_2",
        source: "demo_node_ip_2",
        target: "demo_node_asn",
        relation: "announced_by",
        provenance: demoProvenance("asn", ASN_OBSERVED),
        evidenceSource: "asn",
        firstSeen: ASN_OBSERVED,
      },
      {
        id: "demo_edge_registered",
        source: "demo_node_domain",
        target: "demo_node_registrar",
        relation: "registered_with",
        provenance: demoProvenance("rdap", RDAP_OBSERVED),
        evidenceSource: "rdap",
        firstSeen: RDAP_OBSERVED,
      },
      {
        id: "demo_edge_delegated_1",
        source: "demo_node_domain",
        target: "demo_node_nameserver_1",
        relation: "delegated_to",
        provenance: demoProvenance("dns", DNS_OBSERVED),
        evidenceSource: "dns",
        firstSeen: DNS_OBSERVED,
      },
      {
        id: "demo_edge_delegated_2",
        source: "demo_node_domain",
        target: "demo_node_nameserver_2",
        relation: "delegated_to",
        provenance: demoProvenance("dns", DNS_OBSERVED),
        evidenceSource: "dns",
        firstSeen: DNS_OBSERVED,
      },
      {
        id: "demo_edge_presents_cert",
        source: "demo_node_domain",
        target: "demo_node_cert",
        relation: "presents_cert",
        provenance: demoProvenance("live_tls", CERT_ISSUED),
        evidenceSource: "live_tls",
        firstSeen: CERT_ISSUED,
      },
      {
        id: "demo_edge_shares_san_1",
        source: "demo_node_cert",
        target: "demo_node_sibling_1",
        relation: "shares_san",
        provenance: demoProvenance("certificate_transparency", CT_OBSERVED),
        evidenceSource: "certificate_transparency",
        firstSeen: CT_OBSERVED,
      },
      {
        id: "demo_edge_shares_san_2",
        source: "demo_node_cert",
        target: "demo_node_sibling_2",
        relation: "shares_san",
        provenance: demoProvenance("certificate_transparency", CT_OBSERVED),
        evidenceSource: "certificate_transparency",
        firstSeen: CT_OBSERVED,
      },
      {
        id: "demo_edge_structural_1",
        source: "demo_node_domain",
        target: "demo_node_sibling_1",
        relation: "structurally_identical_to",
        provenance: demoProvenance("derived-from-observation", CT_OBSERVED),
        evidenceSource: "derived-from-observation",
        firstSeen: CT_OBSERVED,
      },
      {
        id: "demo_edge_structural_2",
        source: "demo_node_domain",
        target: "demo_node_sibling_2",
        relation: "structurally_identical_to",
        provenance: demoProvenance("derived-from-observation", CT_OBSERVED),
        evidenceSource: "derived-from-observation",
        firstSeen: CT_OBSERVED,
      },
    ],
  },
  certificate: {
    issuer: "accounts-secure-verify.paypal-billing-update.com",
    subject: "accounts-secure-verify.paypal-billing-update.com",
    validFrom: CERT_ISSUED,
    validTo: "2025-10-29T11:47:00.000Z",
    serialNumber: "9284710325",
    isSelfSigned: true,
    daysUntilExpiry: 360,
  },
  dnsRecords: [
    { type: "A", value: "185.220.101.47", ttl: 300 },
    { type: "A", value: "185.220.101.52", ttl: 300 },
    { type: "NS", value: "ns1.bulkdns-cheap.net", ttl: 3600 },
    { type: "NS", value: "ns2.bulkdns-cheap.net", ttl: 3600 },
  ],
  relatedDomains: [
    { domain: "paypal-billing-update-secure.com", relation: "structurally_identical_to", riskCategory: RiskCategory.Suspicious },
    { domain: "verify-paypal-account-center.com", relation: "structurally_identical_to", riskCategory: RiskCategory.HighRisk },
  ],
  relatedDomainsTotal: 2,
  suspiciousNeighborsCount: 2,
  isMock: true,
  // Every field in this generator is fabricated, so the evidence can
  // never be reported as observed — see `EnrichmentProvenance`.
  enrichmentProvenance: EnrichmentProvenance.Simulated,
  diagnostics: {
    providers: [
      // `simulated` throughout: this demo contacted nothing, and the timings
      // beside it are illustrative rather than measured.
      { provider: "dns", status: "simulated", success: true, durationMs: 62.4, recordCount: 5 },
      { provider: "rdap", status: "simulated", success: true, durationMs: 118.9, recordCount: 1 },
      { provider: "certificate_transparency", status: "simulated", success: true, durationMs: 241.3, recordCount: 1 },
      { provider: "live_tls", status: "simulated", success: true, durationMs: 88.2, recordCount: 1 },
      { provider: "asn", status: "simulated", success: true, durationMs: 54.1, recordCount: 1 },
    ],
    graphConstructionDurationMs: 18.6,
    totalDurationMs: 495.3,
    graphNodeCount: 10,
    graphEdgeCount: 12,
    modelLatencyStatus: "not_deployed",
  },
};

/** Validated once, at module load, against the exact contract a real backend must satisfy — see `mocks/investigations.ts`'s identical discipline. */
export const DEMO_INVESTIGATION: InvestigationResult = investigationResultSchema.parse(demoInvestigationDraft) as InvestigationResult;
