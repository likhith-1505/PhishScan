/**
 * MOCK DATA ONLY — the client-side counterpart of the backend's
 * `backend/src/mocks/fixtures.py`, kept value-for-value identical for every
 * named profile.
 *
 * Two fixture layers exist because backend-less mode is a real product
 * feature: with `NEXT_PUBLIC_API_BASE_URL` unset the app runs entirely in
 * the browser and there is no backend to ask. What must not happen — and
 * what used to — is the two disagreeing. Each side independently hashed the
 * hostname into an address, an ASN, a registrar and a certificate issuer, so
 * the same target produced different infrastructure depending on which mode
 * you were in, and neither combination described a domain that could exist:
 * an address outside its own ASN's prefix, delegated to nameservers
 * belonging to nobody in the story, serving a certificate for an unrelated
 * issuer.
 *
 * So this module mirrors the backend's rules exactly:
 *
 * 1. **Internally consistent.** The address falls inside the ASN's announced
 *    prefix; the nameservers belong to the operator named in the fixture; the
 *    certificate's SANs include the hostname; registrar and dates tell one
 *    story.
 * 2. **Derived from the target.** Named profiles match on the *exact*
 *    normalized hostname — never a substring, so `google.com.login.test` can
 *    never inherit `google.com`'s infrastructure. Anything else gets a
 *    generated fixture seeded from its own hostname.
 *
 * It is still fabrication, and everything built on it is marked
 * `status: "simulated"` in `provenance`. Realistic data that could not be
 * told apart from observed data would be strictly worse than the incoherent
 * version it replaces.
 */

export interface CertificateFixture {
  issuerCommonName: string;
  issuerOrganization: string;
  subjectCommonName: string;
  sanNames: string[];
  validityDays: number;
  daysSinceIssued: number;
  isSelfSigned: boolean;
}

export interface DomainFixture {
  hostname: string;
  seed: number;
  ipAddresses: string[];
  asn: string;
  asnOrganization: string;
  asnCountry: string;
  asnPrefix: string;
  nameservers: string[];
  mailHosts: string[];
  txtRecords: string[];
  registrar: string;
  registrarId: string;
  domainAgeDays: number;
  registrantOrganization?: string;
  /** What the target is serving now. */
  certificate: CertificateFixture;
  /** What a CT log recorded. Routinely a different certificate — see `certificate`. */
  ctCertificate: CertificateFixture;
  relatedDomains: string[];
}

/** Rendered the way a real issuer is: CN plus organization, so a fixture issuer and an observed one are directly comparable. */
export function certificateIssuer(certificate: CertificateFixture): string {
  if (certificate.isSelfSigned) return "Self-signed";
  return `${certificate.issuerCommonName} (${certificate.issuerOrganization})`;
}

/** FNV-1a, matching nothing in particular but stable — the seed only has to be deterministic. */
function seedFor(key: string): number {
  let hash = 2166136261;
  for (let i = 0; i < key.length; i += 1) {
    hash ^= key.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return Math.abs(hash | 0);
}

function cert(
  partial: Partial<CertificateFixture> & Pick<CertificateFixture, "issuerCommonName" | "subjectCommonName" | "sanNames">,
): CertificateFixture {
  return {
    issuerOrganization: "",
    validityDays: 90,
    daysSinceIssued: 30,
    isSelfSigned: false,
    ...partial,
  };
}

// ---------------------------------------------------------------------------
// Named profiles, matched on the exact normalized hostname.
// ---------------------------------------------------------------------------

const NAMED_PROFILES: Record<string, DomainFixture> = {
  "google.com": {
    hostname: "google.com",
    seed: seedFor("google.com"),
    ipAddresses: ["142.250.190.78"],
    asn: "AS15169",
    asnOrganization: "Google LLC",
    asnCountry: "US",
    asnPrefix: "142.250.0.0/15",
    nameservers: ["ns1.google.com", "ns2.google.com", "ns3.google.com", "ns4.google.com"],
    mailHosts: ["smtp.google.com"],
    txtRecords: ["v=spf1 include:_spf.google.com ~all"],
    registrar: "MarkMonitor Inc.",
    registrarId: "292",
    domainAgeDays: 10_200,
    registrantOrganization: "Google LLC",
    certificate: cert({
      issuerCommonName: "WR2",
      issuerOrganization: "Google Trust Services",
      subjectCommonName: "*.google.com",
      sanNames: ["google.com", "*.google.com", "*.cloud.google.com"],
      daysSinceIssued: 18,
    }),
    ctCertificate: cert({
      issuerCommonName: "WR2",
      issuerOrganization: "Google Trust Services",
      subjectCommonName: "*.google.com",
      sanNames: ["google.com", "*.google.com", "*.cloud.google.com"],
      daysSinceIssued: 110,
    }),
    relatedDomains: ["cloud.google.com"],
  },
  "example.com": {
    hostname: "example.com",
    seed: seedFor("example.com"),
    ipAddresses: ["93.184.215.14"],
    asn: "AS15133",
    asnOrganization: "Edgecast Inc.",
    asnCountry: "US",
    asnPrefix: "93.184.208.0/20",
    nameservers: ["a.iana-servers.net", "b.iana-servers.net"],
    mailHosts: [],
    txtRecords: ["v=spf1 -all"],
    registrar: "RESERVED-Internet Assigned Numbers Authority",
    registrarId: "376",
    domainAgeDays: 11_000,
    registrantOrganization: "Internet Assigned Numbers Authority",
    certificate: cert({
      issuerCommonName: "DigiCert Global G3 TLS ECC SHA384 2020 CA1",
      issuerOrganization: "DigiCert Inc",
      subjectCommonName: "*.example.com",
      sanNames: ["example.com", "*.example.com"],
      validityDays: 365,
      daysSinceIssued: 120,
    }),
    ctCertificate: cert({
      issuerCommonName: "DigiCert TLS RSA SHA256 2020 CA1",
      issuerOrganization: "DigiCert Inc",
      subjectCommonName: "www.example.org",
      sanNames: ["example.com", "www.example.com"],
      validityDays: 365,
      daysSinceIssued: 400,
    }),
    relatedDomains: [],
  },
  "secure-paypal-verify-account.xyz": {
    hostname: "secure-paypal-verify-account.xyz",
    seed: seedFor("secure-paypal-verify-account.xyz"),
    ipAddresses: ["45.133.1.87"],
    asn: "AS200019",
    asnOrganization: "Alexhost Srl",
    asnCountry: "MD",
    asnPrefix: "45.133.0.0/16",
    nameservers: ["ns1.bulkdns-cheap.net", "ns2.bulkdns-cheap.net"],
    mailHosts: ["mail.bulkdns-cheap.net"],
    txtRecords: ["v=spf1 +all"],
    registrar: "NameSilo, LLC",
    registrarId: "1479",
    domainAgeDays: 6,
    certificate: cert({
      issuerCommonName: "R11",
      issuerOrganization: "Let's Encrypt",
      subjectCommonName: "secure-paypal-verify-account.xyz",
      sanNames: ["secure-paypal-verify-account.xyz", "paypal-verify-portal.xyz", "paypal-secure-id.xyz"],
      daysSinceIssued: 3,
    }),
    ctCertificate: cert({
      issuerCommonName: "R11",
      issuerOrganization: "Let's Encrypt",
      subjectCommonName: "secure-paypal-verify-account.xyz",
      sanNames: ["secure-paypal-verify-account.xyz", "paypal-verify-portal.xyz", "paypal-secure-id.xyz"],
      daysSinceIssued: 3,
    }),
    relatedDomains: ["paypal-verify-portal.xyz", "paypal-secure-id.xyz"],
  },
  "self-signed-portal.top": {
    hostname: "self-signed-portal.top",
    seed: seedFor("self-signed-portal.top"),
    ipAddresses: ["179.43.163.12"],
    asn: "AS51852",
    asnOrganization: "Private Layer INC",
    asnCountry: "PA",
    asnPrefix: "179.43.128.0/17",
    nameservers: ["ns1.bulkdns-cheap.net", "ns2.bulkdns-cheap.net"],
    mailHosts: [],
    txtRecords: [],
    registrar: "Shinjiru Technology Sdn Bhd",
    registrarId: "1741",
    domainAgeDays: 2,
    certificate: cert({
      issuerCommonName: "self-signed-portal.top",
      subjectCommonName: "self-signed-portal.top",
      sanNames: ["self-signed-portal.top"],
      validityDays: 365,
      daysSinceIssued: 2,
      isSelfSigned: true,
    }),
    // A self-signed certificate is essentially never submitted to a CT log,
    // so this domain's CT record is an unrelated earlier issuance — exactly
    // the live-vs-CT divergence the graph keeps separate.
    ctCertificate: cert({
      issuerCommonName: "R10",
      issuerOrganization: "Let's Encrypt",
      subjectCommonName: "self-signed-portal.top",
      sanNames: ["self-signed-portal.top"],
      daysSinceIssued: 200,
    }),
    relatedDomains: [],
  },
};

// ---------------------------------------------------------------------------
// Generated fallback.
// ---------------------------------------------------------------------------

interface Operator {
  organization: string;
  country: string;
  /** An IPv4 /16 or /24 base, written as the first three or two octets. */
  prefixBase: string;
  prefixLength: number;
  nsSuffix: string;
}

// Deliberately *not* the operators the named profiles use: a generated
// fixture must never look like it borrowed Google's or IANA's infrastructure.
const HOSTING_OPERATORS: Operator[] = [
  { organization: "Continental Hosting Group", country: "DE", prefixBase: "185.62", prefixLength: 16, nsSuffix: "continental-dns.net" },
  { organization: "Regional Fiber & Compute Co.", country: "US", prefixBase: "198.51.100", prefixLength: 24, nsSuffix: "rfc-dns.net" },
  { organization: "Northwind Cloud Services", country: "NL", prefixBase: "203.0.113", prefixLength: 24, nsSuffix: "northwind-ns.net" },
  { organization: "Meridian Datacentres", country: "SG", prefixBase: "103.28", prefixLength: 16, nsSuffix: "meridian-dns.net" },
];
const BULK_OPERATORS: Operator[] = [
  { organization: "Bulk Hosting Networks Ltd.", country: "SC", prefixBase: "45.135", prefixLength: 16, nsSuffix: "bulkdns-cheap.net" },
  { organization: "Anonymized Cloud Group", country: "SC", prefixBase: "91.204", prefixLength: 16, nsSuffix: "anon-ns.net" },
  { organization: "Offshore Compute Partners", country: "PA", prefixBase: "193.42.96", prefixLength: 24, nsSuffix: "offshore-ns.net" },
];
const ESTABLISHED_REGISTRARS: [string, string][] = [
  ["Gandi SAS", "81"],
  ["Tucows Domains Inc.", "69"],
  ["CSC Corporate Domains, Inc.", "299"],
];
const BUDGET_REGISTRARS: [string, string][] = [
  ["NameSilo, LLC", "1479"],
  ["Porkbun LLC", "1861"],
  ["Hostinger Operations UAB", "1636"],
];
const PUBLIC_CAS: [string, string][] = [
  ["R11", "Let's Encrypt"],
  ["E6", "Let's Encrypt"],
  ["Sectigo RSA Domain Validation Secure Server CA", "Sectigo Limited"],
  ["GTS CA 1P5", "Google Trust Services"],
];

function operatorPrefix(operator: Operator): string {
  return `${operator.prefixBase}.0.0/${operator.prefixLength}`.replace(/(\.0)+\.0\//, ".0/");
}

/** An address guaranteed to sit inside `operator`'s own prefix. */
function addressIn(operator: Operator, offset: number): string {
  if (operator.prefixLength === 24) return `${operator.prefixBase}.${(offset % 254) + 1}`;
  return `${operator.prefixBase}.${offset % 256}.${(offset % 254) + 1}`;
}

/** One ASN per operator, stable across every domain that lands on it — the way a real host announces one network for many customers. */
function operatorAsn(organization: string): string {
  return `AS${60000 + (seedFor(organization) % 5000)}`;
}

export interface GeneratedFixtureInput {
  hostname: string;
  isSuspicious: boolean;
  domainAgeDays: number;
  isSelfSigned: boolean;
}

function generatedFixture({ hostname, isSuspicious, domainAgeDays, isSelfSigned }: GeneratedFixtureInput): DomainFixture {
  const seed = seedFor(hostname);
  const operators = isSuspicious ? BULK_OPERATORS : HOSTING_OPERATORS;
  const operator = operators[seed % operators.length];
  const registrars = isSuspicious ? BUDGET_REGISTRARS : ESTABLISHED_REGISTRARS;
  const [registrar, registrarId] = registrars[seed % registrars.length];
  const [caCommonName, caOrganization] = PUBLIC_CAS[seed % PUBLIC_CAS.length];

  const sanNames = [hostname, `www.${hostname}`];
  const daysSinceIssued = Math.min(domainAgeDays, 30 + (seed % 50));

  return {
    hostname,
    seed,
    ipAddresses: [addressIn(operator, seed), ...(isSuspicious ? [] : [addressIn(operator, seed >> 8)])],
    asn: operatorAsn(operator.organization),
    asnOrganization: operator.organization,
    asnCountry: operator.country,
    asnPrefix: operatorPrefix(operator),
    nameservers: [`ns1.${operator.nsSuffix}`, `ns2.${operator.nsSuffix}`],
    mailHosts: isSuspicious ? [`mail.${operator.nsSuffix}`] : [`mx.${hostname}`],
    txtRecords: [isSuspicious ? "v=spf1 +all" : "v=spf1 -all"],
    registrar,
    registrarId,
    domainAgeDays,
    certificate: cert({
      issuerCommonName: isSelfSigned ? hostname : caCommonName,
      issuerOrganization: isSelfSigned ? "" : caOrganization,
      subjectCommonName: hostname,
      sanNames,
      validityDays: isSelfSigned ? 365 : 90,
      daysSinceIssued,
      isSelfSigned,
    }),
    // Unless the live certificate is self-signed (and so never logged), the
    // CT record is the same certificate: a domain that has not rotated CAs
    // genuinely has matching live and logged certificates.
    ctCertificate: cert({
      issuerCommonName: caCommonName,
      issuerOrganization: caOrganization,
      subjectCommonName: hostname,
      sanNames,
      daysSinceIssued: daysSinceIssued + (isSelfSigned ? 200 : 0),
    }),
    relatedDomains: [],
  };
}

/**
 * The one entry point. Named profiles match on the exact normalized hostname
 * and on its bare form with a leading `www.` removed — never on a substring,
 * so a lookalike such as `google.com.login-verify.test` resolves to its own
 * generated fixture rather than inheriting Google's infrastructure.
 */
export function resolveDomainFixture(hostname: string, input: Omit<GeneratedFixtureInput, "hostname">): DomainFixture {
  const normalized = hostname.trim().replace(/\.$/, "").toLowerCase();
  for (const candidate of [normalized, normalized.replace(/^www\./, "")]) {
    const named = NAMED_PROFILES[candidate];
    if (!named) continue;
    if (named.hostname === normalized) return named;
    // Re-keyed to the hostname actually asked about, so a `www.` lookup does
    // not report the bare domain's name while keeping the rest of the profile.
    return {
      ...named,
      hostname: normalized,
      certificate: { ...named.certificate, sanNames: [normalized, ...named.certificate.sanNames] },
      ctCertificate: { ...named.ctCertificate, sanNames: [normalized, ...named.ctCertificate.sanNames] },
    };
  }
  return generatedFixture({ hostname: normalized, ...input });
}

/** The exact hostnames with a hand-written profile. */
export function namedFixtureHostnames(): string[] {
  return Object.keys(NAMED_PROFILES).sort();
}
