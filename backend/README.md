# PhishScan backend

The investigation API behind PhishScan. It's a FastAPI service that takes a URL, runs it through a
pipeline (normalize → enrich → build an infrastructure graph → score → generate findings), and
returns a fully-typed result that matches the frontend's domain model exactly.

Infrastructure enrichment — DNS, domain registration, certificate transparency, network ownership —
can run against real, live providers or a deterministic mock, switched with one setting (see
"Enrichment" below). Detection is a different story: the semantic, graph, and fusion models that
actually produce a verdict and risk score are still deterministic mocks in this build, regardless
of that switch. There's no trained ML behind the scores yet, and every response says so plainly
(`"isMock": true`), live enrichment or not. What's real either way is the architecture — the
pipeline shape, the provider/detector interfaces, the API contract, the error handling. Swapping a
mock detector for a trained model later means writing a new class against an existing interface;
nothing about the orchestrator, the API layer, or the response shape has to change.

## Stack

FastAPI · Pydantic v2 · pydantic-settings · uvicorn · httpx · dnspython · pytest · mypy (strict) · ruff ·
torch (CPU) · torch_geometric

## Running it

```bash
python -m venv .venv
source .venv/bin/activate       # .venv\Scripts\activate on Windows
pip install -r requirements-dev.txt

cp .env.example .env            # optional — sensible defaults work with no .env at all

uvicorn app.main:app --app-dir src --reload
```

Then visit [http://localhost:8000/docs](http://localhost:8000/docs) for interactive OpenAPI docs,
or [http://localhost:8000/api/v1/health](http://localhost:8000/api/v1/health) for a liveness check.

That runs with `PHISHSCAN_ENRICHMENT_MODE=mock` (the default), fully offline, no network access at
all. Real enrichment doesn't need any API keys or paid services either — see "Enrichment" below.
The four `PHISHSCAN_*_API_KEY` settings in `.env.example` are placeholders for a future provider
that does need one; none of the ones wired up so far do.

### Tests, types, lint

```bash
python -m pytest          # 190 tests, all offline and deterministic — real providers are tested
                           # against mocked DNS/HTTP boundaries, never a live network (see "Enrichment")
python -m mypy src        # strict mode
python -m ruff check .
```

## API surface

All under `/api/v1`:

| Method | Path                                       | Purpose                                             |
|--------|--------------------------------------------|------------------------------------------------------|
| GET    | `/health`                                  | Liveness/readiness check                              |
| POST   | `/investigations`                          | Run the full pipeline against a URL, synchronously   |
| GET    | `/investigations`                          | Investigation history, most recent first — compact, never the full graph/findings payload |
| GET    | `/investigations/{id}`                     | Look up a previously completed investigation (the full result — reopening a history item uses this, never a re-run) |
| GET    | `/investigations/{id}/compare/{other_id}`  | Deterministically diff two completed investigations' infrastructure graphs — same target only; see "Investigation comparison" below |
| POST   | `/investigations/{id}/reports`             | Build and persist a security report for a completed investigation |
| GET    | `/reports`                                 | List generated reports, most recent first             |
| GET    | `/reports/{report_id}`                     | Get a previously generated report (full structured content) |
| GET    | `/reports/{report_id}/download`            | Download a report as PDF, streamed from memory        |

`POST /investigations` takes `{"url": "https://example.com"}` and returns the full
`InvestigationResult` — verdict, risk score, confidence, evidence coverage, findings, the
infrastructure graph, DNS/certificate/registrar data, related domains, real diagnostics, and more.
Failures come back as `{"error": {"code": "...", "message": "..."}}`, never a stack trace.

Full request/response schemas, example payloads, and failure modes are in the generated docs at
`/docs` (Swagger UI) and `/redoc`.

## Investigation history and diagnostics

`InMemoryInvestigationRepository` (already the only investigation store this backend has ever had)
gained a `list()` method — `GET /investigations` returns every tracked investigation
(queued/running/completed/failed), most recent first, via a compact `InvestigationListItemSchema`
(id, target URL/domain, status, verdict, risk score, finding count, created-at). It deliberately
never includes the graph or findings payload — a history view fetches the full
`InvestigationResultSchema` only once the user opens a specific investigation
(`GET /investigations/{id}`), which is also how "reopen a past investigation" works on the frontend:
that route never re-runs the pipeline. Re-investigating (resubmitting the same URL) always calls
`POST /investigations` again and always gets a new id — nothing here overwrites a prior
investigation's history entry.

**Diagnostics** (`InvestigationResult.diagnostics`) are real, measured data, not estimates: each
enrichment provider call in `EnrichmentService._safe_call` now returns its own timing/outcome
(`ProviderDiagnostic`), graph construction is timed separately in the orchestrator, and the two are
assembled into `InvestigationDiagnostics` alongside the real total investigation duration and graph
node/edge counts. `model_latency_status` is a fixed `"not_deployed"` — an honest statement, since no
real detection model is wired into this build, not a measurement of one.

**Session-lived persistence, still.** Both the investigation and report repositories are in-memory
and process-local — restarting the backend loses all history and reports. There is still no
database in this build; see "What this build deliberately does not do" below.

## Report generation

`POST /investigations/{id}/reports` turns a completed `InvestigationResult` into a `SecurityReport`
(`domain/report/models.py`) and returns it — a professional, auditable assessment report with a
cover, executive summary, ranked findings, an infrastructure relationship map, technical evidence
tables, evidence sources, graph context, a deterministic recommendation, and disclaimers. Nothing
in the pipeline is an LLM call: `services/report/builder.py`'s `ReportBuilder` builds the executive
summary and recommendation from fixed string templates over structured fields, the same discipline
as everything else in this backend.

**PDF rendering.** `services/report/pdf_renderer.py`'s `PdfRenderer` builds the PDF directly with
[reportlab](https://www.reportlab.com/) (Platypus flowables, plus one custom `Flowable` for the
infrastructure graph page) — not an HTML-to-PDF pipeline and not a screenshot of the web UI.
reportlab was chosen over WeasyPrint (needs a system-level Cairo/Pango/GDK-Pixbuf dependency the
container image would otherwise need to carry) and over a browser-automation stack like Playwright
(nothing here renders arbitrary HTML/CSS or needs to execute JavaScript — see the security posture
below). It installs as a pure-Python-compatible wheel (`reportlab` + `pillow`, both manylinux
wheels) with no extra system packages, and adds a few megabytes to the image — negligible next to
the existing PyTorch/PyG dependency.

**Graph rendering.** The PDF's infrastructure graph page uses `services/report/graph_layout.py`'s
`layout_graph` — a small, dependency-free breadth-first layering from the subject node (not the
frontend's dagre, which is JS-only) — so the report's graph page is deterministic and topology-aware
without pulling in a new dependency just for one static page. It draws directly from
`graph.nodes`/`graph.edges`; no relationships are inferred or invented for the report.

**Persistence.** `repositories/report_repository.py`'s `InMemoryReportRepository` mirrors
`InMemoryInvestigationRepository` exactly — process-local, gone on restart. A real store can replace
it later without changing `ReportService` or anything above it.

**Security posture.** Report generation never fetches a URL, never renders arbitrary HTML/CSS,
never executes JavaScript, and never touches the filesystem — `PdfRenderer.render()` takes a
`SecurityReport` (already-structured data) and returns `bytes` entirely in memory.
`GET /reports/{id}/download` streams those bytes directly; there is no report-id → file-path
construction anywhere, so there's no path to get wrong. `Content-Disposition`'s filename is
sanitized before it's ever interpolated into a header.

**Model status.** Every report's `assessment.modelStatus` is `"experimental"` for as long as
`InvestigationResult.is_mock` is `true` — today, always. The report's disclaimers section says so
explicitly, and observed infrastructure/findings are described as independent of that flag.

## How it's put together

```
src/domain/            the model — enums, InvestigationResult, Finding/Evidence, the infrastructure
                        graph, detection signals. No knowledge of HTTP, providers, or persistence.
                        infrastructure/canonicalize.py + identity.py: pure normalization and
                        deterministic node/edge ID rules — see "Infrastructure graph" below.
                        infrastructure/snapshot.py: the GraphSnapshot the GraphSAGE step consumes.
src/ml/graphsage/       inductive GraphSAGE over InfrastructureGraph — feature encoding, the model,
                        unsupervised + supervised training, inference, evaluation metrics, threshold
                        selection, and serialization. Depends only on domain.infrastructure; never
                        imports providers/, services/enrichment/, or services/investigation/. Not
                        wired into the API yet — see "GraphSAGE" below.
src/ml/dataset/         the temporal training dataset pipeline: source adapters, URL/label
                        normalization, dedup, graph_at_time, chronological splits (generic — shared
                        with the semantic branch below), overlap diagnostics, cold-start
                        stratification, and experiment orchestration. Depends on ml/graphsage/
                        (one-directional); reuses services.investigation's URL normalizer and
                        services.graph's context calculator, nothing else from services/ or
                        providers/ — see "Temporal dataset & training pipeline" below.
src/ml/semantic/        the independent URL-semantic Transformer branch: a custom character-level
                        tokenizer, a small CPU Transformer encoder, a classification head, training,
                        inference, evaluation, and serialization. Never imports ml.graphsage,
                        providers/, services/enrichment/, or the orchestrator — the only exceptions
                        are services.investigation's URL normalizer and (in experiment.py only)
                        ml.graphsage's generic metrics/threshold utilities — see "Semantic
                        Transformer" below.
src/ml/experiments/     the graph-only vs. semantic-only comparison experiment: shared-sample
                        alignment, coverage/manifest reporting, disagreement/correlation/calibration
                        analysis, and the compare_modalities CLI. The one package allowed to depend
                        on both ml.graphsage and ml.semantic — neither of those depends on the other
                        or on this one. No fusion of any kind lives here — see "Graph vs. semantic
                        comparison" below.
src/ml/seeding.py       one seed_everything() shared by all three ml/ branches — no graph or URL
                        knowledge of its own; ml/graphsage/seeding.py and ml/semantic/seeding.py both
                        re-export it for backward-compatible import paths.
src/providers/          DnsProvider, RdapProvider, CertificateTransparencyProvider, AsnProvider —
                        abstract interfaces, each with a mock implementation and a real one
                        (resolver.py, client.py, crt_sh.py, client.py). Nothing above this layer
                        knows or cares which is behind the interface. source.py, errors.py, and
                        http.py hold what every real provider shares: source-attribution metadata,
                        a typed error vocabulary, and a retry-with-backoff GET helper.
src/services/
  enrichment/            runs the providers concurrently, degrades gracefully if one fails, logs
                         investigation_id/provider/duration/success/error_code for every call
  graph/                 builder.py turns enrichment into a canonical InfrastructureGraph, never
                         calling a provider itself; context.py computes GraphContext (how much
                         structure exists to reason over) from the graph alone
  detection/             SemanticDetector / GraphDetector / FusionDetector interfaces + mocks.
                         Fusion's graph_weight scales with graph context — a sparse graph never
                         gets to vote as heavily as a rich one, even in this mock build.
  findings/              turns structured evidence into human-readable Findings via deterministic
                         rules — no LLM, no free text generation
  investigation/         normalize_url() + the orchestrator that wires everything above together
src/repositories/       InvestigationRepository interface + an in-memory implementation
src/api/                 request/response schemas (camelCase over the wire), route handlers,
                         exception → HTTP error mapping
src/app/                 composition root (dependencies.py) and the FastAPI app factory (main.py)
src/mocks/               shared deterministic mock data generation (seeded by hostname)
src/config/              environment-based settings (pydantic-settings)
tests/                   556 tests: 200 covering URL normalization, canonicalization, graph
                         construction, graph context, graph snapshots, finding generation, fusion
                         weighting, orchestration, the API layer, CT latency/resilience, real
                         provider parsing/error handling against a mocked DNS/HTTP boundary, and the
                         live-enrichment graph provider; 212 under tests/ml covering feature
                         encoding, leakage prevention, temporal filtering, sampling, the graph model,
                         unsupervised + supervised training, inference, metrics, thresholding,
                         serialization, and the dataset/experiment pipeline (including a synthetic
                         end-to-end regression test); 77 under tests/ml/semantic covering the
                         tokenizer, the Transformer encoder, the classifier, training, inference,
                         checkpointing, architectural isolation, and a second synthetic end-to-end
                         regression test; 67 under tests/ml/experiments covering sample alignment
                         (including a deliberately mismatched-domain adversarial fixture), coverage,
                         the manifest, disagreement/correlation/calibration statistics, the shared
                         split/threshold-policy guarantees, and a third synthetic end-to-end
                         comparison — see "GraphSAGE", "Temporal dataset & training pipeline",
                         "Semantic Transformer", and "Graph vs. semantic comparison" below
```

`app/dependencies.py` is the only file that imports a concrete provider or detector implementation
— everything else depends on the abstract interfaces in `providers/*/interface.py` and
`services/detection/*.py`. `get_dns_provider()`, `get_rdap_provider()`, `get_certificate_provider()`,
and `get_asn_provider()` are the four functions that switch between mock and real based on
`PHISHSCAN_ENRICHMENT_MODE` — that's the entire surface a future real detector would touch too.

## Live TLS certificate enrichment

`providers/tls/live.py` is the only component in PhishScan that opens a socket
to a target. It performs one TLS handshake against an address DNS already
returned, with the canonical hostname as SNI, reads the leaf certificate, and
closes. No HTTP request is made, so no redirect can change the target identity.

**The leaf, by construction.** `getpeercert(binary_form=True)` returns the peer
certificate only — an intermediate or root can never be mistaken for the
target's certificate.

**Verification is deliberately off, and the check is done anyway.** A phishing
investigation has to be able to *see* an expired, self-signed or mismatched
certificate; a verifying handshake would refuse it and report nothing. So the
checks `check_hostname=True` would have performed are instead performed on the
parsed certificate and reported as evidence:

- `matches_hostname` — RFC 6125 matching against the certificate's DNS SANs.
  Wildcards match exactly one label, and only as the complete leftmost label.
  The naive version of this check is a suffix comparison, which is wrong in a
  way that matters: `wrong.host.badssl.com` ends with `.badssl.com`, but the
  `*.badssl.com` certificate served there does not cover it.
- `validity` — `currently_valid` / `expired` / `not_yet_valid`, classified
  against the observation instant. `days_until_expiry` alone could not express
  `not_yet_valid` at all: a certificate whose `not_before` is in the future
  still has a positive number of days until it expires.

Neither is enforced. "A certificate was obtained" and "the certificate is valid
for this host" are separate facts, and a mismatch is a real signal — shared
hosting routinely presents its default certificate to a domain it was never
issued for.

**Every field comes from one certificate.** The subject used to fall back to
the *investigated hostname* when the certificate carried no subject common name
— ordinary now that SAN is authoritative — which displayed the target's name as
the certificate's subject. The fallbacks are now the subject CN, the subject's
RFC 4514 string, and the first DNS SAN, all of which are read off the
certificate itself.

**Destination safety.** Addresses come from this investigation's own DNS answer
and every one is checked against `providers/net_guard.py` *before* a socket is
opened; the connection is then made to that exact validated address, so there
is no window for a second resolution to return something different. The
handshake is attempted against each permitted address in DNS order and the
first success wins, with `peer_address` recording which endpoint actually
served the certificate — a hostname can resolve to many addresses and they need
not agree.

**Timestamps.** `source.retrieved_at` is when the handshake happened;
`not_before` / `not_after` are facts about the certificate. They are never
interchanged.

**Separate from certificate transparency, always.** Only a live observation
creates a `presents_cert` edge. If the handshake fails there is no certificate
node at all — never a CT record promoted into the gap — and CT evidence remains
its own `observed_in_ct` relationship.

Verified against `openssl s_client`: SHA-256 fingerprints and validity dates
match exactly for github.com, wikipedia.org, cloudflare.com, xn--mnchen-3ya.de
and expired.badssl.com.

## RDAP registration enrichment

`providers/rdap/client.py` follows RFC 7484's bootstrap mechanism rather than
hard-coding a registry: fetch IANA's published TLD-to-RDAP-server registry,
find the servers for the target's TLD, and query the domain there. The
bootstrap file is fetched once per process behind a double-checked lock, so
four concurrent lookups produce one fetch.

**TLD extraction is the single last label**, which is what the registry is
keyed on. `.co.uk` is not a bootstrap key; `.uk` is, and a `foo.example.co.uk`
lookup correctly reaches Nominet through it. This is deliberately *not* a
registered-domain calculation — that needs a public suffix list, and RDAP does
not require one.

**Three outcomes, kept distinct.** Two were previously conflated with provider
failure:

| outcome | meaning | reported as |
| --- | --- | --- |
| 200 with an RDAP object | registered | `ok` |
| 404 from the registry | the domain is **not registered** | `empty`, `registration_status: not_registered` |
| TLD absent from bootstrap | no RDAP service **exists** for this TLD | `failed`, `rdap_tld_not_supported` |
| 429 / 5xx / timeout / malformed | the registry could not be reached or read | `failed`, its own code |

A 404 used to raise, so "this domain is not registered" and "the registry is
down" both surfaced as *RDAP failed* with no evidence recorded either way — an
unregistered domain is a real and interesting observation, not an outage. And
roughly a third of TLDs, `.de` and `.io` among them, publish no RDAP service at
all; calling that "unavailable" implied a retry might clear it.

**Parsing degrades safely.** Events are selected by `eventAction`, never by
array position. Registrar identity comes from an entity with the `registrar`
role — a registrant, abuse or technical contact is never mistaken for one — and
its IANA Registrar ID is preferred over the display name for graph identity.
Registrant data is redacted for most domains under GDPR and is represented as
absent rather than inferred from another entity. Missing vCards, truncated
vCards, non-dict entities and malformed timestamps all yield `None` for that
field and leave the rest intact.

**Nameservers** are read from `ldhName` (the A-label), lowercased,
root-dot-stripped and deduplicated — normalized identically to DNS nameserver
values so the two sources cannot produce two identities for one nameserver.

**Registry status is evidence, not threat intelligence.**
`clientTransferProhibited` and friends are normal locks on well-managed
domains. They are preserved verbatim and no finding rule reads them.

**Timestamps.** `registered_on`, `expires_on` and `updated_on` are registry
facts about the past; `source.retrieved_at` is when this lookup ran. They are
never interchanged — a 1995 registration date must not become an observation
instant, which is asserted directly against the graph builder.

**SSRF.** The RDAP server origin can only come from IANA's bootstrap data,
fetched over HTTPS; the hostname reaches the URL path and never the origin.
Redirects are same-origin and bounded (`providers/http.py`).

## DNS enrichment

`providers/dns/resolver.py` is the only component that resolves anything.
`NormalizedUrl.hostname` goes in; a `DnsLookupResult` comes out; the graph
builder reads that result and never re-resolves.

**Record types queried:** A, AAAA, NS, MX, TXT — each an independent query,
issued concurrently. CNAME is deliberately **not** queried: the product has no
alias relationship in its graph model, and collecting a record nothing can
represent would be data that never reaches the canonical evidence model.
`DnsRecord.type` names CNAME as a possible value for future use; a test asserts
the gap stays deliberate rather than accidental.

**Failure states are not collapsed.** Three outcomes were previously caught
together and reported as "no records of this type":

| resolver outcome | meaning | now |
| --- | --- | --- |
| `NXDOMAIN` | the name does not exist | definitive; empty result |
| `NoAnswer` | exists, no records of this type | definitive; empty result |
| `NoNameservers` | SERVFAIL/REFUSED from every nameserver | **failure** |
| `Timeout` | no answer in time | **failure** |

The rule is that a lookup where *nothing* answered definitively raises rather
than returning zero records. Previously only an all-timeout counted as failure,
so four timeouts plus one SERVFAIL produced a clean empty result —
indistinguishable from a domain that genuinely has no DNS. A resolution failure
is a fact about us, not about the domain.

One record type failing never erases the others: A succeeding while AAAA times
out yields the A record and a logged warning.

**Normalization** happens in the provider, not in the resolver closure, so it
applies to every `resolve_fn` including injected ones. Names are lowercased and
root-dot-stripped; TXT is left byte-for-byte because its content is opaque and
case-sensitive. Values are deduplicated per `(type, value)` — a name appearing
as both NS and MX is two observations, the same answer returned twice is one.
Before this, `NS1.EXAMPLE.COM.`, `ns1.example.com` and `ns1.example.com.` were
three records in the evidence list and one node in the graph.

**Timestamps.** `source.retrieved_at` is when the lookup ran. DNS answers carry
no history and none is invented — there is no `first_seen` for a DNS record
beyond the moment it was observed. TTLs are carried through from the answer.

**DNS answers cannot steer outbound connections.** The addresses DNS returns
are attacker-influenced. The ASN provider only formats them into a query name
and never connects; live TLS is the sole component that opens a socket to one,
and it filters through `providers/net_guard.py` first — verified against
loopback, RFC 1918, link-local, carrier-grade NAT, IPv6 loopback and
link-local, and IPv4-mapped IPv6 forms of all of them.

**Isolation.** The provider is an `lru_cache`d singleton sharing one dnspython
resolver (no cache configured, so no shared answer state). Sequential and
concurrent lookups on that shared instance were tested for cross-contamination;
the module holds no mutable state.

## Target identity

`services/investigation/url_normalization.normalize_url` is the single
authoritative normalization boundary. Everything downstream consumes
`NormalizedUrl.hostname`, and `tests/test_url_identity.py` proves they agree by
capturing what each one actually sends rather than asserting it in prose.

`NormalizedUrl` guarantees, for `hostname`:

- **percent-decoded** — `%65xample.com` is `example.com`
- **lowercased**
- **root dot stripped** — `example.com.` is `example.com`
- **A-label (punycode)** — `münchen.de` is `xn--mnchen-3ya.de`
- **pure ASCII, no `%`** — so no consumer can re-encode it differently
- **valid as a DNS name** — no empty labels, labels ≤63, name ≤253
- **already canonical** — `canonical_domain(hostname) == hostname`, so the name
  queried and the graph node built are the same domain

`original` preserves exactly what the user typed. `canonical` drops the
fragment (browsers never send one) and userinfo (`https://evil.test@example.com`
is a request to `example.com`; the userinfo is a display trick), and keeps the
path and query verbatim.

**Identity semantics.** Scheme, port, path, query, casing and percent-encoding
do not make a different *domain*: all of them collapse to one
`domain:<hostname>` graph node. They do make a different *investigation* —
investigation ids are fresh per submission and no cache is keyed on the URL, so
two submissions of the same target are two observations of one domain, which is
what the comparison feature is built on.

**Redirects cannot change target identity.** Nothing in the pipeline fetches
the target URL. The only redirect following is in `providers/http.py`, bounded
and same-origin, and it applies to first-party services (crt.sh, Cert Spotter,
the IANA RDAP bootstrap) — never to the investigated host. Live TLS connects to
a validated IP with SNI and speaks no HTTP.

**Intentionally not provided.** There is no `registered_domain` field. Deriving
one correctly needs a public suffix list (`example.co.uk` is not `co.uk`), and
a last-two-labels approximation would be wrong for a large slice of the real
web. RDAP needs only the final label for its bootstrap lookup and computes that
itself. Adding a plausible-looking but incorrect field would be worse than its
absence.

## Enrichment

There is one enrichment path and it queries live providers: DNS resolution,
RDAP registration lookup, a live TLS handshake, certificate transparency via
crt.sh, and a Team Cymru ASN lookup. The composition root returns each
provider's `Real*` implementation unconditionally — there is no mode switch,
no per-provider override, and no fallback from a real provider to a
fabricated one.

A provider that fails raises; `EnrichmentService` records the failure and the
evidence is simply absent. `GET /api/v1/health` reports
`enrichmentSource: "live_providers"`, and each investigation's
`enrichmentProvenance` reports what actually ran.

### The mock purge

`PHISHSCAN_ENRICHMENT_MODE` used to select between real and fabricated
providers **and defaulted to `mock`**, so a deployment could answer every
request perfectly well while inventing all of its infrastructure evidence.
That switch, the setting, and the fabricated providers are gone from `src/`
entirely:

| Was | Now |
| --- | --- |
| `src/mocks/` | `tests/fixtures/simulated/` |
| `src/providers/*/mock.py` (5 files) | `tests/fixtures/simulated/*_provider.py` |
| `MockSemanticDetector` (hash-seeded) | `LexicalSemanticDetector` (URL-derived) |
| `MockGraphDetector` (hash noise) | `StructuralGraphDetector` (counts observed structure) |
| `MockFusionDetector` | `WeightedFusion` |
| `Settings.enrichment_mode` | removed |
| `healthz enrichmentMode: mock\|real` | `enrichmentSource: live_providers` |

Nothing under `src/` imports fabricated data any more — the sanctioned-importer
list in `tests/test_no_fixture_leakage.py` is now empty, and
`tests/test_provider_composition.py` walks the AST of every module under `src/`
to enforce it. `.dockerignore` keeps `tests/` out of the image, so the shipped
container has no fabricated-data module in it at all.

Tests inject the simulated providers explicitly, from the outside: an autouse
fixture in `tests/conftest.py` overrides the FastAPI dependency graph, so the
suite never touches the network even though production has no mock branch to
select.

### The simulated fixtures (test-only) are coherent, not just deterministic

`mocks/fixtures.py` decides one `DomainFixture` per target and every mock provider reads it. That
replaced five providers each independently hashing the hostname into its own answer, which was
deterministic but *incoherent*: `google.com` came back on a random address, announced by an ASN
whose prefix did not contain it, delegated to Cloudflare, registered through a generic registrar,
and serving a Let's Encrypt certificate. Every value was stable; the combination described no
domain that could exist.

Two rules hold, and `tests/test_fixture_coherence.py` enforces both:

1. **Internally consistent** — the address falls inside the ASN's announced prefix, the
   nameservers belong to the operator the registration names, the certificate's SANs cover the
   hostname, and the registration dates are ordered and match the reported age.
2. **Target-derived** — named profiles match on the *exact* normalized hostname (and its bare
   `www.`-stripped form), never a substring, so `google.com.login-verify.test` gets its own
   generated fixture instead of inheriting Google's infrastructure. Anything unnamed is generated
   from its own hostname and is coherent the same way.

None of this makes the data real, and it is not meant to: every provider above still reports a
`mock_*` identity, which marks each node and edge `simulated`. Realistic data that could not be
told apart from observed data would be strictly worse than the incoherent version it replaced.

**DNS.** `providers/dns/resolver.py` resolves A, AAAA, NS, MX, and TXT for the normalized hostname
only, never an arbitrary URL and never anything pulled from a submitted page, using
[dnspython](https://www.dnspython.org/)'s async resolver. Each record type is resolved
independently, so a missing AAAA or a timed-out TXT query doesn't stop the others from coming
back. NXDOMAIN (the name genuinely doesn't exist) is treated as a normal, empty result rather than
an error — only every single record type timing out counts as a real provider failure.

**RDAP.** `providers/rdap/client.py` deliberately isn't legacy WHOIS. It follows the standards-based
bootstrap mechanism from [RFC 7484](https://www.rfc-editor.org/rfc/rfc7484): fetch IANA's published
TLD-to-RDAP-server registry (`data.iana.org/rdap/dns.json`, cached in memory once per process
rather than hard-coding any one registry's server), then query whichever server IANA says is
actually responsible for the target's TLD. Registrar, creation/expiration/update dates,
nameservers, and status codes all come back structured. Registrant and organization details go
through the same path but are redacted by almost every registrar in practice these days (GDPR), so
expect `null` there more often than not — that's the honest answer, not a bug.

**Live TLS.** `providers/tls/live.py` performs an actual TLS handshake against the target and reads
the leaf certificate it is served. This is the only component in PhishScan that opens a socket to a
target's own infrastructure, so it carries the security burden for that decision: it never resolves
anything itself (it connects to an address the DNS provider already returned), every candidate
address must pass `providers/net_guard.py`'s "globally routable" check first, it is port 443 only,
it follows no redirects, and it writes no request bytes — the handshake completes, the certificate
is read, the connection closes. Certificate verification is deliberately **off**: a phishing
investigation has to be able to *see* an expired, self-signed, or mismatched certificate, so
verification's conclusions (`is_self_signed`, `days_until_expiry`) are recomputed from the parsed
certificate instead of being inherited from a check that would have refused the handshake.

`net_guard` is an allowlist of one property rather than a denylist of known-bad ranges, because a
denylist fails open on every range someone forgot. It rejects loopback, RFC 1918, link-local
(including `169.254.169.254`), carrier-grade NAT, documentation ranges, multicast, the IPv6
equivalents, and IPv4-mapped IPv6 forms of all of them. The check runs against the *resolved
address* immediately before connecting, and the connection is made to that exact validated address
— validating a hostname and then reconnecting by name would be a textbook DNS-rebinding hole.


### Where fabricated data is allowed to live

There are exactly three places, and nothing else in `src/` may import from
`mocks/` — `tests/test_no_fixture_leakage.py` walks the import graph and fails
on the edit that adds a fourth:

| Location | Status | Reachable from a real investigation? |
| --- | --- | --- |
| `providers/*/mock.py` | the mock providers themselves | only under `PHISHSCAN_ENRICHMENT_MODE=mock`, and everything they produce is marked `simulated` |
| `mocks/` | the fixture registry those providers read | same |
| `services/detection/{semantic,graph}.py` | the unimplemented detectors | yes, in every mode — reported as `isMock: true` on every investigation |

The third is a known, labelled gap in the *assessment* layer, not in
infrastructure evidence. It is listed in the leakage test explicitly so it
stays an acknowledged exception rather than a tolerated one.

There is no fallback between these and the real providers. A real provider
that fails raises; `EnrichmentService` records the failure and the evidence is
simply absent. No code path substitutes fabricated data for a failed lookup,
and `test_no_fixture_leakage.py` asserts that no real provider module can even
import its mock counterpart.

### Provider status

`ProviderDiagnostic.status` distinguishes four outcomes that a boolean could
not:

| status | meaning |
| --- | --- |
| `ok` | ran against the real service and returned data (`recordCount` says how much) |
| `empty` | ran, and the service genuinely had nothing — a real answer about the domain |
| `failed` | ran and failed; `errorCode` says how |
| `simulated` | no provider was contacted, so the timing describes a function call |

`empty` vs `failed` is the one that matters: "this domain has no logged
certificate" and "the certificate lookup is broken" used to report
identically, which meant a certificate-less investigation could not be read.

### No conclusion without evidence

Two places used to state a verdict without reference to what had been
collected, and both now check first:

- **The headline summary.** At zero evidence coverage it says the domain *has
  not been assessed*, rather than the low-risk wording ("nothing points to
  malicious intent") that reads as a clean bill of health nobody earned.
- **The baseline finding.** `FindingEngine` emits `No Corroborating Findings`
  only when checks actually completed, and names which ones. When no provider
  returned usable data it emits `Insufficient Evidence` instead, listing the
  providers that were unavailable.

A domain whose DNS returns nothing and whose registration lookup fails has not
been cleared of anything. Presenting absence of evidence as evidence of
absence is the most consequential mistake this product could make, so it is
tested (`tests/test_investigation_invariants.py::TestNoConclusionWithoutEvidence`)
rather than left to review.

### crt.sh reliability audit

crt.sh was unreachable for the whole of this audit, so the section below
records what was observed and — importantly — what could not be checked.

**Upstream behaviour observed.** DNS resolves (91.199.212.73), TCP connects,
and TLS completes, so the failure is at the application layer. The service
sits behind a CDN whose backends were in two different broken states at once:

```
https://crt.sh/?q=example.com&output=json   -> 502, nginx, text/html, 150 bytes   (8/8 probes)
https://crt.sh/                             -> 404, Apache, text/html, 253 bytes  (6/6 probes)
http://crt.sh/?q=…                          -> 301 -> https://crt.sh/?q=…
```

Both the 502 and the 404 are upstream failures. The Apache 404 in particular
is *not* crt.sh's "no results" convention — it is a backend serving the wrong
vhost — which is why a 404 is only accepted as an empty result when it carries
an actual JSON array.

**The request we generate**, for the domains checked:

```
https://crt.sh/?q=github.com&output=json
https://crt.sh/?q=wikipedia.org&output=json
https://crt.sh/?q=example.com&output=json
```

The query is the bare normalised hostname — lowercased, root dot stripped, no
scheme, port, path or query carried over from the submitted URL. Verified in
`tests/test_ct_integration_audit.py::TestRequestConstruction`.

**What the audit proved offline.** Request construction, hostname
normalisation, redirect handling, retry bounds, content-type validation, all
seven failure modes, SAN aggregation and deduplication, wildcard handling,
certificate selection, and observation timestamps — all against a mock
transport, in `tests/test_ct_integration_audit.py`.

**What remains unproven until crt.sh recovers.** The parser reads eight
fields — `id`, `issuer_name`, `common_name`, `name_value`, `not_before`,
`not_after`, `serial_number`, `entry_timestamp`. These match the shape the
existing fixtures use and the widely-documented crt.sh JSON, but **no live
response was available to validate them against**, so this is the one part of
the integration that has not been confirmed against the real service. The
parser is defensive about it — non-dict entries are skipped, missing fields
are tolerated, and an entry without parseable validity dates simply does not
become the selected certificate — so an unexpected schema degrades to "no
certificate found" rather than to a crash or a wrong certificate.

**Three client-side defects found and fixed:**

1. *Redirects were handled only by an httpx default.* `follow_redirects`
   defaults to `False`, so any 3xx became `ct_unavailable` — a normal HTTP
   response reported as an outage. crt.sh demonstrably issues redirects (the
   301 above). Now followed deliberately, bounded to three hops, and **only
   within the same origin**: a redirect off-origin is returned unfollowed, so
   whoever controls the configured host cannot steer this service elsewhere.
2. *Wildcard SANs leaked into `related_domains`.* `*.example.com` is a pattern
   covering the target's own subdomains, not a related domain. The mock
   provider already excluded wildcards, so the two implementations of one
   interface disagreed. The wildcard is still preserved in `san_names`, which
   is the raw observation.
3. *The frontend labelled the live certificate as CT evidence.*
   `lib/evidence.ts` attributed `investigation.certificate` — a live TLS
   handshake — to `certificate_transparency`. The two are separate
   observations that routinely disagree, which is the whole reason the API
   returns them as separate fields. Now attributed to `live_tls`, with the CT
   record listed separately when one exists.

None of these three is the cause of the current outage, and none makes it
disappear. Verified end-to-end through the composed stack while crt.sh was
down:

```
github.com     CT=failed ct_unavailable  ctCert=None ctNodes=0 ctEdges=0  liveCert=Sectigo…
wikipedia.org  CT=failed ct_unavailable  ctCert=None ctNodes=0 ctEdges=0  liveCert=YE2 (Let's Encrypt)
example.com    CT=failed ct_unavailable  ctCert=None ctNodes=0 ctEdges=0  liveCert=Cloudflare…
```

A CT failure contributes no node, no edge and no certificate, and does not
prevent the investigation from completing on the evidence that is available.

### Certificate transparency: two sources

CT is the only enrichment source with two independent implementations, because
it is the only one that kept being unavailable. crt.sh is a single
community-run service with no uptime guarantee and was returning 502s
throughout the period this was built; a capability that depends on it alone is
a capability that is frequently absent.

| | |
| --- | --- |
| Primary | `crt.sh` (`PHISHSCAN_CT_PRIMARY`, default `crt_sh`) |
| Secondary | SSLMate Cert Spotter (`PHISHSCAN_CT_SECONDARY`, default `cert_spotter`) |
| Composite | `providers/ct/failover.py` |

Both implement `CertificateTransparencyProvider` and return the same canonical
result, so nothing above the provider layer knows there is more than one
service involved.

**Fallback semantics**, exhaustively:

| primary | secondary | outcome |
| --- | --- | --- |
| certificate found | *not called* | `available`, via primary |
| failed (timeout / 5xx / malformed / rate-limited) | called | whatever the secondary returns |
| no certificates | **called** | see below |
| failed | failed | `unavailable` — no certificate |
| no certificates | no certificates | `no_data` — no certificate |

The empty case needed a decision. An empty result from one log-search service
is weak evidence that no certificate exists — the two index overlapping but
different sets of CT logs, with different retention — so an empty primary does
trigger the secondary. `unavailable` and `no_data` are never collapsed: "the
logs hold nothing for this domain" is a finding about the domain, "we could not
reach the logs" is a finding about us.

A successful primary does **not** trigger the secondary. Both are free
third-party services and there is nothing to gain from a second request for
evidence already in hand. A consequence worth stating: because the two never
hold a certificate simultaneously, `providers` always names exactly one
service. There is no merge step, and adding corroboration would need a
deliberate always-query-both mode rather than a merge that silently never
fires.

**Cert Spotter specifics.** `GET /v1/issuances?domain=<host>&include_subdomains=false`,
one DNS name, never silently widened. Its response shape was taken from an
actual response rather than assumed: `id`, `tbs_sha256`, `cert_sha256`,
`pubkey_sha256`, `dns_names`, `issuer{friendly_name,name,pubkey_sha256}`,
`not_before`, `not_after`, `revoked`. Two absences matter and are not filled
in — it reports **no serial number** (the `cert_sha256` fingerprint stands in,
being strictly more precise) and **no CT log entry timestamp** (so
`observed_at` stays `None` rather than being backfilled with the retrieval
time, which would claim an observation instant that was never reported).

Pagination walks the `after` cursor and is bounded on every axis: 5 pages, 200
issuances, stop on an empty page, and stop on a repeated cursor — a server
whose cursor stops advancing is a bug this client must not turn into an
infinite loop.

**Authentication is optional.** Cert Spotter allows a limited number of
unauthenticated domain searches, intended for personal and evaluation use; a
deployment doing real volume should set `PHISHSCAN_CERTSPOTTER_API_KEY`, which
is sent as a bearer token. The key is read from backend settings only, is never
sent to the frontend, and is never logged — log fields are constructed
explicitly rather than by spreading a request object, so it cannot reach a log
record by accident. HTTP 429 is surfaced as its own `ct_rate_limited` code so a
deployment hitting the evaluation quota can tell that from an outage;
`Retry-After` is reported, not slept on, because an investigation must not
block on a rate limit.

**Certificate selection**, when several issuances match: prefers one covering
the queried hostname exactly, then one currently inside its validity window,
then the most recently issued. Never simply the first result. This selects the
most relevant *logged* certificate and is never presented as the certificate
the host is serving — that is live TLS's job and lives in a different field.

**CT is still not live TLS.** The target only gets a `presents_cert` edge to a
certificate an actual handshake observed; a CT entry gets `observed_in_ct`.
They routinely differ, and did in verification: github.com serves a Sectigo
**E36** certificate while CT's most relevant record is Sectigo **R36**.

### CT correctness: scoping, identity, and history

**Search semantics are exact-hostname**, and both providers now enforce that on
the response rather than trusting it. Cert Spotter is queried with
`include_subdomains=false`; crt.sh's `q=` is a looser identity search. Every
returned certificate is checked against the queried host with the RFC 6125
matcher in `providers/tls/hostname_match.py` — the same routine live TLS uses —
and one that does not cover the host is discarded. A certificate that is not
this host's certificate must not contribute its SAN list, or unrelated domains
become "related domains" of the target.

Wildcards match exactly one label, so `*.example.com` covers
`a.example.com` but neither `example.com` nor `a.b.example.com`. A suffix check
would accept the last of those.

**Certificate identity is the DER SHA-256 digest** wherever a provider reports
one. It previously came from the provider's own record id, which identifies
*its log entry*, not the certificate — so a certificate observed both live and
in CT became two graph nodes. wikipedia.org demonstrated it: identical
fingerprints, node ids `ctid-16313322805` and `ctid-08e0b65d…`. Cert Spotter
reports `cert_sha256`; crt.sh reports no digest, so its record id remains the
fallback there.

**Temporal safety.** CT observation times come from outside this service and
feed a dataset that filters on `first_seen`. An `observed_at` at or after the
collection instant is discarded in favour of the collection time — the only
moment this service can vouch for — so no CT observation can place evidence
before it was actually collected. Cert Spotter reports no CT log timestamp at
all and none is invented.

**Verified against `openssl`**, not against our own output: the CT fingerprint
matches the live certificate exactly for wikipedia.org, example.com and
xn--mnchen-3ya.de. github.com legitimately differs — CT's most relevant logged
issuance is not the one currently served, which is precisely the distinction
between logged and presented.

**crt.sh remains unreachable** (502 on every attempt across this and the
previous three milestones), so its parser is exercised against its recorded
response shape rather than live. That is a limitation, not a verification.

### Provenance

Every graph node and edge carries an `EvidenceProvenance` (`domain/infrastructure/provenance.py`):
the evidence `source` (`dns`, `rdap`, `live_tls`, `certificate_transparency`, `asn`, `target`,
`derived-from-observation`), a `status`, the `provider` identity that supplied it, and when it was
observed.

`status` is the field that matters, and the one whose absence caused the defect this exists to
prevent:

| status | meaning |
| --- | --- |
| `observed` | a real provider saw this, and it describes the present |
| `historical` | really observed, but by a log describing the past — a CT entry |
| `simulated` | fabricated by a mock provider; never a real-world fact |
| `derived` | computed by comparing other evidence, not reported by any provider |
| `unavailable` | consulted, and could not be attributed |

It is **always derived from the `EnrichmentSource.provider` that actually produced the data**, never
passed in by the caller and never read from configuration. `GraphBuilder` used to label each node
with a hardcoded category string chosen by whichever of its branches ran, discarding the provider
identity entirely — so `MockDnsProvider`'s invented address and `RealDnsProvider`'s resolved address
serialized to byte-identical JSON all the way to the UI. `provenance` is a required field with no
default, so a builder branch that cannot say where its data came from cannot construct a node at
all.

Records persisted before this field existed still load: a narrow `model_validator` reconstructs
provenance from the old `evidence_source` string with status `unavailable`. Deliberately not
`observed` — a legacy record stored only the category, which is exactly what cannot distinguish
resolved infrastructure from fabricated infrastructure, so upgrading it would quietly relabel
fabricated data already sitting in people's databases as real.

### Live data truth audit

Fresh real investigations of `openai.com`, `proton.me`, `github.com`, `wikipedia.org`,
`example.com` and `xn--mnchen-3ya.de` were traced field by field and checked against `dig`,
`openssl s_client`, Team Cymru whois, RIPEstat, and each registry's own RDAP.

* **DNS, RDAP, ASN, live TLS matched the independent source exactly.** The only transformations
  are canonicalization: hostnames lowercased and root-dot-stripped, and the certificate serial
  rendered as canonical minimal-hex — `openssl` prints `05E4DD…`, PhishScan `5E4DD…`, the same
  integer (`{serial:X}` in `providers/tls/live.py`). DNS answer *order* varies run to run behind a
  CDN; the graph is order-independent because every identity is content-derived.
* **Every graph node and edge traced to a concrete observation.** `resolves_to`/`delegated_to`
  from a DNS record; `announced_by` from the ASN lookup *for that specific IP* (per-address, never
  IP A's ASN on IP B's node); `registered_with` from an RDAP entity; `presents_cert` from a live
  handshake only; `shares_san` from a real SAN entry; `structurally_identical_to` marked `derived`,
  naming no provider. wikipedia.org's 14 related domains are exactly the 14 non-wildcard, non-self
  SANs on its live certificate.
* **crt.sh was 502 and Cert Spotter rate-limited throughout.** No fixture was substituted:
  `certificate_transparency` is `None` and the diagnostic reads `failed / ct_unavailable`, which
  the UI keeps distinct from "the logs hold nothing" (`ct.py`'s `NO_DATA` vs `UNAVAILABLE`).
* **`.me` and `.de` have no RDAP endpoint in IANA's bootstrap registry** (verified against
  `data.iana.org/rdap/dns.json`), so `rdap_tld_not_supported` is correct — `registrar` is absent,
  not fabricated, and the diagnostic says why.
* **Controlled failure of each provider** never produced `0`, `empty`, `safe`, or a made-up value:
  the field goes absent and the diagnostic goes `failed` with its specific `error_code`. Total
  failure lands at `unassessed` / `insufficient_evidence`, not `low` / `legitimate`.
* **No production module reaches a fixture, simulator, or hardcoded target table.** The only
  domain-name literals in `src/` are `BRAND_DOMAINS` / `LOW_COST_TLDS` in
  `services/detection/heuristics.py` — detection-rule inputs that feed the semantic *score*,
  disclosed in that module's own docstring, never an observation.

Pinned by `tests/test_live_observation_provenance.py`. Remaining, minor: when *both* CT sources
fail the failover collapses their per-source errors (`ct_rate_limited` vs a 502) into one
`ct_unavailable`; and the collapsed Technical Analysis panel renders a failed-RDAP registrar as
"Not available" with the "why" carried only by the provider-status grid and the partial-evidence
banner on the same screen.

### CT failover provenance audit

The chain from a failed crt.sh to the report was traced end to end and instrumented at the
HTTP layer (`event_hooks` on the shared `httpx` client) plus per-provider `lookup` recorders,
so "was this service called" is a captured fact, not an inference from the code.

* **Live runtime, both services down.** crt.sh timed out (6s budget) and unauthenticated Cert
  Spotter returned `429` for every real target tried (`openai.com`, `example.com`, `github.com`).
  Both `lookup`s ran — two outbound `GET https://crt.sh/?q=<host>&output=json`, two outbound
  `GET https://api.certspotter.com/v1/issuances?domain=<host>&…` — the failover raised
  `ct_unavailable`, and the investigation completed with `certificate_transparency = None`, no CT
  graph node, and the diagnostic `failed / ct_unavailable`. Never `no_data`, never a fabricated
  certificate. The live TLS certificate for the same host was still reported, in its own section,
  never promoted into the CT section.
* **crt.sh success path could not be verified live** (502 on every probe, matching the three
  prior milestones); the Cert Spotter success path could not be verified live either (the
  unauthenticated per-day query quota was exhausted for this IP and no API key is configured).
  Neither was faked. The failover decision, both parsers, and the full
  provider→graph→API→report chain are instead pinned deterministically in
  `tests/test_ct_failover_provenance.py`: the production `FailoverCertificateTransparencyProvider`
  over the production `RealCrtSh…`/`RealCertSpotter…` providers, with only `httpx.MockTransport`
  standing in for the network — a forced crt.sh 502 paired with a real-shaped Cert Spotter
  issuances response, and every other row of the fallback table.
* **Fix — the report no longer hard-codes `crt.sh`.** `_evidence_sources` in
  `services/report/builder.py` (and its orphaned TypeScript port `src/lib/report-builder.ts`)
  emitted `source: "crt.sh"` for *any* CT certificate. With crt.sh returning 502s for months, the
  common real path is the Cert Spotter fallback — so a Cert Spotter certificate was being
  attributed, in the user-facing report, to a service that returned an error. The label is now
  read from the CT certificate node's provenance `provider` (or, when that node merged with an
  identical live-TLS observation, from the `observed_in_ct` edge): `Certificate Transparency
  (crt.sh)`, `Certificate Transparency (Cert Spotter)`, or the bare category when the provider
  identity is unavailable or simulated. Two real reports were generated to confirm it —
  fallback-success names Cert Spotter, both-fail carries no CT evidence-source entry at all.
* **Graph provenance already correct.** A Cert Spotter certificate node, its `observed_in_ct`
  edge, its SAN-sibling domain nodes and their `shares_san` edges all carry `provider =
  cert_spotter`, `status = historical`, `source = certificate_transparency` — derived through
  `_finalize`'s `model_copy`, which keeps the answering provider's `EnrichmentSource`. The
  derived `structurally_identical_to` edge stays `derived` / no provider. No live-TLS provenance
  leaks into a CT entity or vice versa.
* **Known limitation (unchanged, now pinned).** When *every* CT service fails the per-service
  `certificate_transparency:crt_sh` / `:cert_spotter` diagnostic rows are not emitted — the
  failover raises and `_safe_call` collapses the stage to one `ct_unavailable` row. The distinct
  failure modes survive only in the logs. The stage-level outcome stays correct and is what the
  security conclusion depends on. Pinned by
  `test_known_limitation_per_service_rows_are_lost_when_every_service_fails`.

## Infrastructure graph

`GraphBuilder` (`services/graph/builder.py`) turns one investigation's `EnrichmentResult` into a
canonical `InfrastructureGraph` — canonical in the specific sense that node and edge identity is
**deterministic**, never a random ID: the same domain, IP, ASN, registrar, nameserver, or
certificate produces the same node ID every time it's observed, whether that's twice in one
investigation or once each across two different ones. That's what makes the graph a meaningful
input to a future GraphSAGE step rather than just a rendering of one API response — node identity
has to be stable across snapshots for embeddings to mean anything. The builder itself is pure: it
only reads the `EnrichmentResult` it's given, makes no network calls, and calls no provider.

```
Domain ──resolves-to──► IP ──announced-by──► ASN
  │
  ├──registered-with──► Registrar
  ├──delegated-to─────► Nameserver
  │
  └──presents-cert────► TLS Certificate ──shares-SAN──► Sibling Domain
                                 │
                                 └── (derived) Domain ──structurally-identical-to──► Sibling Domain
```

**Node types:** `domain`, `ip`, `asn`, `registrar`, `nameserver`, `tls_certificate` — the six this
build actually constructs. `html_hash` and `favicon_hash` exist in the type vocabulary for later
(content-hash-based clustering isn't part of the pipeline yet) but are never required and never
emitted here.

**Edge types:** `resolves_to`, `announced_by`, `registered_with`, `delegated_to`, `presents_cert`,
and `shares_san` are the six built directly from evidence — each one only exists if the
corresponding provider actually returned that specific fact (a `resolves_to` edge only exists
because DNS actually returned that IP; a `shares_san` edge only exists because a real certificate
listed that domain as a SAN). `structurally_identical_to` is the one derived edge: whenever a
certificate's SAN list connects the target domain to a sibling, the builder draws both the raw
`shares_san` evidence edge (certificate → sibling) *and* this higher-level inference edge (target
→ sibling) alongside it. That second edge is what `FindingEngine` and the API's `relatedDomains`
field already key off of — it's not optional scope creep, it's how "these two domains share
infrastructure" surfaces anywhere in the product today. No edge type beyond this committed set of
seven is ever constructed.

**Identity and canonicalization** (`domain/infrastructure/canonicalize.py` and `identity.py`):

| Entity | Node ID | Canonicalization |
|---|---|---|
| Domain | `domain:<canonical-domain>` | lowercased, trailing dot stripped, Unicode (IDN) labels normalized to punycode |
| IP | `ip:<canonical-ip>` | `ipaddress.ip_address(...).compressed` — IPv6 shorthand and full form match |
| ASN | `asn:<canonical-asn>` | digits extracted and re-prefixed — `"as 012345"` and `"AS12345"` match |
| Registrar | `registrar:<iana-id or slugified name>` | prefers RDAP's IANA Registrar ID; falls back to a conservatively slugified name — never fuzzy-matched, so two differently-named registrars are never merged |
| Nameserver | `nameserver:<canonical-domain>` | same rule as Domain — nameservers are hostnames |
| TLS Certificate | `certificate:<crt.sh id or issuer+serial hash>` | prefers crt.sh's own stable per-certificate ID; a serial number alone is only unique per-issuer, so the fallback always pairs it with the issuer |

A wildcard SAN (`*.example.com`) is recognized explicitly (`is_wildcard_san`) and is **never**
turned into a literal Domain node — it's evidence about a pattern, not an independently observed
domain, and the builder has no other signal (no crawl, no separate related-domain provider) to
confirm that pattern's base domain actually exists. It's recorded as `wildcard_sans` metadata on
the certificate node instead, still fully visible, just not asserted as a real domain node.

**Timestamps.** Every node/edge's `first_seen` is the relevant provider's own
`EnrichmentSource.retrieved_at` — when *this investigation* actually fetched that evidence — never
the graph-build instant. `last_seen` is left `null` unless there are genuinely two distinct
observation timestamps to report, which today is only true for certificates: a CT log's
`entry_timestamp` (`observed_at`) can meaningfully predate the moment we queried crt.sh
(`retrieved_at`), so the certificate node gets `first_seen = observed_at`,
`last_seen = retrieved_at`. Everywhere else, this system has exactly one observation per
investigation — there's no database yet, so there's no second observation to report — and
inventing a `last_seen` equal to `first_seen` would imply a repeat observation that never happened.
`retrieved_at` is explicitly *not* treated as a creation/registration timestamp anywhere; a
certificate's own `issued_at`/`expires_at` (its validity window) are kept as separate metadata,
distinct from when this system happened to observe it.

**Evidence source.** Every node and edge carries `evidence_source` — which provider category the
evidence actually came from: `"dns"`, `"rdap"`, `"certificate_transparency"`, `"asn"`, `"target"`
(the subject domain itself — the analyst's own submitted URL, not evidence *from* a provider), or
`"derived-from-observation"` (the one case where a relationship is computed by comparing
separately-observed facts rather than reported by a single provider: `structurally_identical_to`,
built by comparing two domains' independently-observed certificate SAN evidence — see the graph
diagram above). It's `null` only when a relationship genuinely has no attributable source; never
fabricated to fill the field. Named `evidence_source`, not `source`, specifically because
`InfrastructureEdge.source` already means "this edge's topological source node id" — the two are
unrelated concepts that would collide under one name (see `domain/infrastructure/models.py`).
Certificate nodes additionally carry `certificate_id` and `san_count` (a real count of the
certificate's actual SAN entries) when crt.sh provided them — the wire fields the frontend's
Relationship Inspector reads for its "Evidence" section; both are `null`, never a placeholder value,
when genuinely unavailable.

**Deduplication.** Nodes are keyed by their deterministic ID: building the graph never produces two
nodes for what canonicalizes to the same entity (two SAN entries that differ only in case, an IPv6
address observed in shorthand and full form, ...) — a second observation of the same entity merges
into the first (keeping the earliest `first_seen` / latest `last_seen`) rather than duplicating.
Edges are keyed by `(source, relation type, target)` for the same reason — the same relationship
observed twice collapses to one edge, never two.

**Sparse graph context** (`services/graph/context.py`, `GraphContextCalculator`) measures how much
there actually is to reason over: `node_count`, `edge_count`, `target_degree`, `neighbour_count`,
`neighbourhood_density`, `known_related_domains`, plus `strength` (a `limited`/`moderate`/`rich`
bucket) and `graph_context_strength` (the same read as a float in `[0, 1]`, for a numeric consumer
— most concretely, a future GraphSAGE input). Neither `strength` nor `graph_context_strength` is a
confidence value; both describe how much infrastructure was actually observed, never how safe the
result is. This is exactly the sparse-context-aware gate `FusionDetector` already uses to shrink
`graph_weight` when a domain simply hasn't been observed much — see `services/detection/fusion.py`.

**Partial enrichment.** The graph represents exactly what's known and nothing more: if CT is
unavailable, the DNS/RDAP/ASN-derived nodes are still there and there's simply no certificate node;
if ASN is unavailable, the IP node exists without an `announced_by` edge; if RDAP is unavailable,
the DNS-derived graph is still fully valid, just without a registrar; if DNS itself is unavailable,
no IP node is ever fabricated — not even from an ASN result that happens to carry an IP string,
since that string was never independently confirmed to be *this* domain's IP. In the limit, every
provider failing still produces a valid one-node graph (just the subject domain) rather than an
error.

**Graph snapshot** (`domain/infrastructure/snapshot.py`, `GraphSnapshot`) packages one
investigation's graph as a single immutable, serializable object — `investigation_id`,
`target_node_id` (always present as a node in the graph), `created_at`, the `InfrastructureGraph`,
and the `GraphContext` — the shape a future GraphSAGE training/inference step will actually consume.
No graph database is introduced for this; an in-memory domain object, built fresh per investigation,
is deliberately all this milestone adds.

## Pre-dataset audit findings

A deep adversarial audit ahead of feeding this pipeline real data. Four
defects were found by execution rather than by reading, and each was
reproduced before it was fixed.

### Internationalized hostnames were queried in the wrong form

`normalize_url` returned the raw Unicode hostname. dnspython IDNA-encodes
internally, so DNS happened to query the right name — but the crt.sh query
string and the RDAP path were built by percent-encoding that raw form:

```
input      https://ехample.com/          (Cyrillic е and х)
DNS        xn--ample-ywe6i.com           correct, by accident
crt.sh     %D0%B5%D1%85ample.com         a name in no CT log
RDAP       %D0%B5%D1%85ample.com         a name in no registry
graph id   domain:xn--ample-ywe6i.com    disagreed with what was queried
```

Registration and certificate evidence for an IDN target came back wrong or
empty, and the subject's graph identity named a different domain from the one
looked up. That matters most for homograph domains — the exact case this
product exists to examine. `NormalizedUrl.hostname` is now always the A-label
form, so every consumer agrees by construction; `url` still shows what the
user typed. A hostname that cannot be IDNA-encoded is rejected rather than
forwarded, because a silent failure downstream reads as "this domain has no
records".

### Control characters survived into hostnames

`any(char.isspace())` rejects tabs and CRLF but not NUL or the other C0
controls, so `https://exa\x00mple.com/` normalized cleanly and reached
dnspython, the RDAP path builder and the crt.sh query string. Now rejected at
the boundary.

### Observation timestamps could be temporally impossible

`observed_at` is the CT log's own `entry_timestamp` — external data this
service does not control — and it was assigned to `first_seen` unconditionally
while `last_seen` took the retrieval time. A log entry dated after retrieval
produced a node whose `first_seen` was later than its `last_seen`; a
far-future one was presented as something this service had observed.

This is not cosmetic: `ml.dataset.temporal.graph_at_time` filters training
samples on `first_seen`, so a manipulated value changes which evidence a
future model is allowed to see. The observation time is now used only when it
genuinely precedes retrieval; otherwise the retrieval time is used, because
that is the instant this service can actually vouch for.

### Provider record counts counted the wrong thing

`_record_count` guessed by attribute name — the first of
`records`/`certificates`/`san_names` that happened to be a list. Both
certificate providers carry `san_names`, so one certificate with 41 subject
alternative names was reported to the diagnostics panel as "41 records", which
reads as 41 certificates. Counting is now explicit per result type.

### What was tested and found sound

Stated specifically, because "no bugs found" is only meaningful alongside what
was actually attempted.

- **Graph construction** — empty, single-node, duplicate A records, mixed-case
  and trailing-dot nameservers, self-referential SANs, a SAN equal to a
  nameserver, an ASN naming an address DNS never returned, malformed IP and
  ASN literals, 100 SANs, wildcard-only SANs. No duplicate node or edge ids,
  no dangling edges, no self-loops, deterministic across rebuilds, malformed
  values skipped with a warning rather than dropped silently.
- **Persistence** — double schema initialization, 200 concurrent writes, 50
  concurrent writes to one id, interleaved reads and writes, a corrupt payload
  injected directly into the table, a valid-JSON-wrong-shape payload, missing
  collections. Valid records survive a corrupt neighbour; the corrupt row is
  skipped rather than taking the listing down.
- **API** — missing/null/empty/wrong-type/extra fields, wrong casing,
  non-JSON bodies, arrays at the root, a 5000-character URL, path traversal
  and SQL-injection shapes in path parameters, Unicode and NUL in ids. All
  return structured errors; no stack traces or internal detail escape.
- **Frontend HTML sinks** — no `dangerouslySetInnerHTML`, `innerHTML`, `eval`
  or `new Function` anywhere in `src/`, so reflected error text cannot become
  markup.
- **Report filenames** — quotes, CRLF, traversal sequences and Unicode all
  reduced to a safe token before reaching `Content-Disposition`.
- **Mock/real isolation** — with every real provider broken at its boundary,
  a real-mode investigation returns `insufficient_evidence` at zero coverage
  with one node, and the serialized result contains no fixture value of any
  kind.
- **Container** — non-root user, volume chowned at build time, no privileged
  or capability grants, and a `.dockerignore` that keeps tests, virtualenvs,
  caches and model checkpoints out of the image.

### Not fully verified

- **crt.sh response parsing against the live service.** crt.sh has been down
  for the whole of this work; the parser's field names match the fixtures and
  the documented shape but have not been confirmed against a real response.
- **Frontend runtime state** (stale query cache, double submission, back/
  forward behaviour) was reviewed for data-honesty but not exercised under
  concurrent interaction.
- **Disk-full and database-locked** persistence behaviour was not simulated.

## Detection: what is real, and what is not

Nothing in the assessment layer is a trained model. That is stated on every
investigation (`modelStatus: not_deployed`) and is why no result carries a
model confidence.

What the detectors do produce is **genuinely computed from their inputs**:

- `LexicalSemanticDetector` runs four hand-written rules over the submitted
  hostname (brand lookalike outside the brand's own domain, credential
  keyword, low-cost TLD, subdomain depth). Every point of its score traces to
  a matched rule.
- `StructuralGraphDetector` counts flagged structure actually present in the
  observed graph, capped so graph *breadth* alone cannot saturate it.
- `WeightedFusion` is a documented weighted mean, weighted down when graph
  context is thin.

**What was removed.** The previous implementations added hash-derived noise to
their scores and invented a confidence outright:

```
semantic  score = profile.base_score + (seed % 21) - 10       # +/- 20 points from a digest
semantic  confidence = min(97, 60 + (seed % 35))              # wholly invented
graph     score = 8 + ... + (seed % 15) - 7                   # +/- 7 points from a digest
graph     confidence = min(97, 55 + ((seed >> 2) % 40))       # wholly invented
```

A hostname's score moved by up to twenty points based on nothing but a digest
of its own characters, and the UI rendered the invented confidence as a
labelled meter. Both are gone. `modelConfidence` is now absent from every
response and the PDF prints "Not reported" where it used to print a
percentage.

These rules are not a classifier and are not calibrated. They are labelled
EXPERIMENTAL because that is what they are, and they will be replaced by the
trained model.

### Credibility audit: the LOW verdict is not a safety claim

A separate audit traced every user-visible sentence back to the rule that
produced it and corrected the ones that implied a stronger conclusion than a
deterministic heuristic scoring 0 can support. `WeightedFusion` labels any
score below its suspicious threshold `Classification.LEGITIMATE`; on a real
domain that only means *four lexical rules did not match and the structural
rules did not fire* — an absence of adverse signal, not a verification.

- **Headline summary.** The LOW line was "not associated with meaningful
  semantic or infrastructure risk indicators at the time of analysis" — a
  cleared-verdict reading that also implied a full infrastructure examination
  which, with CT frequently unavailable, rarely happens. It now says the
  domain "did not match any of PhishScan's current phishing heuristics …
  This is an absence of signal, not a verified all-clear."
- **Verdict badge.** The `Legitimate` classification rendered a green
  `ShieldCheck`; a checkmark asserts "verified". It is now a plain `Shield`,
  and the (currently unrendered) display label is "No adverse signal".
- **"Model assessment · Experimental"** → **"Heuristic assessment ·
  Experimental"**; the tooltip no longer calls the rules a "development-build
  model" or mentions a "model confidence" that is never produced. "Model
  evidence" → "Signal strengths".
- **"Why it was flagged" / "Risk factors"** retitle to "Checks performed" /
  "Checks summary" when no finding is Suspicious-or-worse — a clean domain's
  one finding is the absence observation "No Corroborating Findings", and an
  absence is not a reason a domain "was flagged" or a risk factor.
- **Report narrative.** "(classified as legitimate)" is dropped; the clause
  is kept only for an adverse `phishing`/`suspicious` classification, which
  is a real claim the rules make.

Pinned by `tests/test_credibility_language.py`. An adverse verdict is
untouched — the audit's rule was precise language, not uniform caution.

## Assessment states

An investigation ends in one of four states. Three are verdicts; the fourth is
the absence of one.

| `classification` | `riskCategory` | Means |
| --- | --- | --- |
| `legitimate` | `low` / `guarded` | Evidence was collected and nothing in it was notable |
| `suspicious` | `suspicious` | Evidence supports caution, no single indicator conclusive |
| `phishing` | `high_risk` / `critical` | Multiple corroborating indicators |
| `insufficient_evidence` | `unassessed` | **No infrastructure evidence was collected, so nothing was assessed** |

The fourth exists because of one rule:

> **No evidence is not the same as no problem.**

A target whose providers all failed has not been examined and found clean — it
has not been examined. Reporting that as `legitimate` turns an outage, an
NXDOMAIN, or a parked domain into a clean bill of health, which is the most
consequential thing this product can get wrong.

`unassessed` is deliberately **not** a point on the risk scale. Every other
`RiskCategory` answers "how severe is this"; this one says the question was
never answerable. It is excluded from `RISK_CATEGORY_ORDER` for that reason —
an unassessed target does not sit above or below a low-risk one.

### The rule, and its asymmetry

`domain/investigation/assessment.py` is four lines of policy:

```
if evidence_coverage > 0:       -> unchanged
if classification != LEGITIMATE -> unchanged
else                            -> INSUFFICIENT_EVIDENCE / UNASSESSED
```

The asymmetry is the point. Absence of evidence blocks only the *reassuring*
verdict; it never creates or strengthens an adverse one. A provider failing
must not be able to make a target look malicious, so `suspicious` and
`phishing` pass through untouched — those rest on the URL's own lexical
properties, which are available whether or not any provider answered.

**One provider failing is not enough.** `evidence_coverage` is an equal share
per provider that returned usable data, so DNS + RDAP + ASN succeeding while
certificate transparency is down scores 60, not 0, and the target stays
assessable. Only *every* provider failing or returning nothing reaches zero.

**It is not a confidence threshold.** It asks whether anything was collected —
a fact about the run — not how sure a model is. The boundary sits at literally
zero. Model uncertainty is a separate problem and is not addressed here.

### Where the state surfaces

The verdict badge and gauge read `unassessed` and show "Not assessed" with an
em-dash in place of a score; the gauge arc stays unfilled. The subject graph
node carries `info` severity rather than `low`, so it is not painted as
low-risk. The report narrative gets its own sentence ("could not assess it: no
infrastructure evidence was collected"), its metadata `riskScore` is `null`,
and the PDF prints "Not reported" wherever a score would go — that last one
mattered: the metric strip was printing "RISK SCORE 13 / 100" two lines above
a narrative saying no score was reported.

**Known limitation.** `riskScore` on the investigation payload itself still
carries the raw number the detectors computed, because making it nullable
ripples through the gauge, comparison, history and the Zod contract. Every
presentation surface declines to show it, and `classification` and
`riskCategory` in the same payload both say `unassessed` — but a consumer
reading `riskScore` alone would be misled. Worth revisiting when the wire
contract next changes for the trained model.

## Detection layer: audited behaviour and known weaknesses

The semantic, graph and fusion detectors are unimplemented placeholders — this
is stated on every investigation as `isMock: true`. A forensic audit of their
*logic* (not their accuracy) found four defects that made them wrong in ways a
trained model would not fix, because they were errors of reasoning rather than
of calibration. All four are fixed; the tests that pin the corrected behaviour
are in `tests/test_detection_false_positives.py`.

### What was wrong

**Certificate breadth was being read as risk.** `GraphBuilder` marked every
domain appearing in a certificate's SAN list `SUSPICIOUS`, and
`MockGraphDetector` scores `8 + 12 × suspicious_neighbours` — so eight SAN
entries saturated the graph score at 100. Measured against live enrichment:

| domain | SANs | flagged siblings | graph score | verdict |
| --- | --- | --- | --- | --- |
| github.com | 2 | 0 | 11 | legitimate |
| wikipedia.org | 41 | 14 | 100 | **suspicious** |
| amazon.com | 47 | 40 | 100 | **suspicious** |
| google.com | 65 | 15 | 100 | **suspicious** |
| microsoft.com | 163 | 162 | 100 | **suspicious** |

github.com passed only because its certificate happens to carry two names.
Sharing a certificate is what every organisation serving multiple hostnames
does; the relationship is real evidence and is still recorded (`shares_san`,
`structurally_identical_to`), but the graph builder had no basis for the
judgment it was attaching to it.

**Brand matching was a substring test.** `"microsoft" in hostname` classified
`support.microsoft.com` and `aws.amazon.com` as impersonation, and pushed
`login.microsoftonline.com` — Microsoft's production sign-in endpoint — to a
`phishing` verdict at risk 83.5. A hostname inside a brand's own registrable
domain is definitionally not impersonating it, which is now the rule.

**A hardcoded allow-list suppressed scoring for six domains.** `KNOWN_BRANDS`
gave `google.com` et al. a reduced base score, which is not a detection rule
and produced the contradiction above: the brand's own domain was exempt while
its subdomains were flagged as impersonating it. Removed — the corrected brand
rule makes it unnecessary.

**A fabricated domain age was steering real verdicts.** `base_score` added 15
points when `domain_age_days < 30`, and that value is a hash of the hostname:
cloudflare.com hashes to 3 days against a real registration age of 6394. The
semantic detector reads this score in real mode too. The term is removed;
domain age is still surfaced as a finding, from the real RDAP observation.

### After the fixes, against live providers

| domain | before | after |
| --- | --- | --- |
| wikipedia.org | suspicious (50.0) | legitimate (3.5) |
| microsoft.com | suspicious (57.5) | legitimate (20.5) |
| google.com | suspicious (53.0) | legitimate (16.0) |
| amazon.com | suspicious (50.0) | legitimate (4.5) |
| aws.amazon.com | suspicious (61.0) | legitimate (2.0) |
| support.microsoft.com | suspicious (42.95) | legitimate (5.25) |
| login.microsoftonline.com | **phishing (83.5)** | suspicious (38.0) |

### Weaknesses that remain, and what they need

These are **not** fixed, deliberately. Each needs evidence this build does not
have, and guessing at a rule would repeat the mistakes above.

- **A brand's other registrable domains are unknown.**
  `login.microsoftonline.com` still matches the `microsoft` token because
  `microsoftonline.com` is not `microsoft.com`. Enumerating a brand's real
  domains would reintroduce exactly the hardcoded allow-list this audit
  removed. *Needs: labelled data associating brands with their domain
  portfolios.*
- **Token matching has no notion of visual or lexical similarity.**
  `notgoogle.com` matches on substring; `g00gle.com` does not match at all.
  *Needs: the trained semantic model.*
- **`suspicious_neighbours` is now effectively always zero.** Nothing else
  assigns severity to a non-subject node, so that feature of
  `MockGraphDetector` is inert. Judging a neighbour requires evaluating it,
  which is the graph model's job. *Needs: GraphSAGE.*
- **Fusion is a weighted mean, so a strong signal is diluted by a neutral
  one.** A hostname scoring 83 semantically lands at ~45 fused when the graph
  *was evaluated* and found nothing, because "no suspicious infrastructure
  found" votes at full weight for legitimacy. That is a real finding voting,
  and it is deliberate. It no longer happens when the graph could not be
  evaluated at all — see "Graph availability vs. context vs. score" below.
  *Needs: the trained fusion model.*
- **In mock mode only, one property drives both signals.** The fixture's
  `is_self_signed` is derived from `uses_free_tld`, which also adds to the
  semantic score, so those two signals are correlated in mock mode. In real
  mode `is_self_signed` comes from the actual certificate and the correlation
  does not exist.

### Graph availability vs. context vs. score

Three separate questions, deliberately carried as three separate fields,
because one number cannot answer all of them and `graphSignal: 0` on its own
answers the first two wrongly:

| Field | Question | Values |
| --- | --- | --- |
| `graphEvaluationState` | Was there anything to assess? | `evaluated`, `no_observed_infrastructure` |
| `graphContextStrength` | How much was there? | `limited`, `moderate`, `rich` |
| `graphSignal` | What did assessing it find? | 0-100 |

- **`graphSignal: 0` with `evaluated`** means the graph was assessed and
  nothing raised the score. That is a finding, it is real evidence, and it
  legitimately pulls the fused score down at its context-scaled weight.
- **`no_observed_infrastructure`** means the graph holds only the submitted
  target — every provider failed, or none contributed an IP, ASN, registrar,
  nameserver or certificate. The score is 0 because nothing was assessed, not
  because the assessment came back clean.
- **`limited` context** means the graph exists and has some content, but not
  much. It is a statement about data availability, never about safety.

None of the three is a confidence or a probability, and none is exposed as a
percentage of anything.

**What fusion does with them.** The score is always
`semantic * w_s + graph * w_g` with `w_s + w_g == 1`:

```
evaluated                    w_g = clamp(0.5 * ctx_multiplier, 0.15, 0.85)
                             ctx_multiplier: limited 0.35, moderate 0.7, rich 1.0
no_observed_infrastructure   w_g = 0.0, w_s = 1.0
```

The second case is renormalization onto the modality that has evidence, not a
special score. Previously the unavailable case kept its context-scaled weight
and multiplied a graph score of `0.0` by it, which is not neutral: it dragged
the result toward zero in proportion to `w_g`, so a hostname the semantic
rules scored 80 came out at 66 purely because its providers had failed —
absence of graph evidence reported as partial reassurance. It is not the
reverse error either: nothing is added for the missing modality, so an
unavailable graph can neither raise nor lower the result.

Whether the *investigation as a whole* collected enough to be assessed is a
separate question with a separate answer — the evidence floor in
`domain/investigation/assessment.py`, which turns a clean verdict on zero
coverage into `INSUFFICIENT_EVIDENCE` / `UNASSESSED`. A graph that could not
be evaluated does not by itself make an investigation insufficient: DNS
failing while RDAP succeeds still yields a useful, partially-covered result.

### What was checked and found sound

Absence of provider data cannot become evidence of maliciousness: with no
enrichment, `suspicious_neighbours` is 0 and `self_signed` is False, so the
graph score falls to its floor rather than rising. Fusion reads two disjoint
input sets (the semantic detector sees only the hostname string; the graph
detector sees only graph structure), so it does not double-count a single
observation. Findings do not feed back into any score.

## Investigation comparison

`GET /investigations/{id}/compare/{other_id}` (`domain/investigation/comparison.py`,
`compare_investigations`) deterministically diffs two completed investigations' infrastructure
graphs — added/removed/unchanged nodes and edges, compared by canonical node/edge **id**, never by
presentation label, and never fuzzy-matched. It's a pure function over two already-fetched
`InvestigationResult`s (no repository access, no network calls of its own): both investigations are
looked up through the same `InvestigationService.get()` the existing `GET /investigations/{id}`
route uses, so a missing id raises the same `INVESTIGATION_NOT_FOUND` 404 either route would.

**Same target only.** If the two investigations' domains differ, the endpoint returns 400 with the
exact message `"Investigation comparison is only available for the same target."`
(`TARGET_MISMATCH`) — this is not a general multi-target analytics endpoint, and two unrelated
domains are never silently diffed against each other.

**Ordering.** The caller's `{id}`/`{other_id}` order doesn't determine which is "earlier" —
`compare_investigations` always compares `submitted_at` and reports the chronologically earlier
investigation as `earlier` and the other as `later`, so `GET /a/compare/b` and `GET /b/compare/a`
return the same comparison.

**What "added"/"removed" means.** A node or edge counts as added if its deterministic id appears in
the later investigation's graph but not the earlier one's; removed is the reverse; everything else
is unchanged (counted, not listed — `unchangedNodeCount`/`unchangedEdgeCount`). Because node/edge
identity is the same deterministic scheme "Infrastructure graph" above describes, this comparison is
meaningful across two independent investigations, not just within one — two investigations of the
same domain that observed identical infrastructure produce an empty diff (`addedNodes`,
`removedNodes`, `addedEdges`, `removedEdges` all `[]`), which the frontend renders as "No observed
infrastructure changes", never a fabricated difference.

**What this does not claim.** The comparison describes WHAT infrastructure changed between two
observations. It does not, and never will, characterize a change as malicious, does not compute a
"relationship confidence" or risk delta, and does not attempt campaign attribution — see "What this
build deliberately does not do" below. The frontend's comparison graph colors new/removed/unchanged
entities for legibility, explicitly labeled "CHANGE STATUS", not risk.

**No comparison-specific storage.** This reuses the existing in-memory investigation repository —
there is no separate comparison database or cache; every comparison is recomputed on request from
the two investigations' already-stored results.

**Timeline.** There's no server-side comparison-timeline endpoint. The frontend derives its evidence
timeline entirely client-side from `addedNodes` that carry a real `firstSeen` — deliberately not
duplicated here, and deliberately not extended to `removedNodes`, since there is no real "when did
this disappear" timestamp to report for a removed entity.

## Evidence & Assessment Center

Makes the evidence chain a finding actually rests on — Finding → Evidence → graph entity/relationship
→ source → timestamp — explicit and navigable, rather than something only implicit in the code. No
new domain concept was introduced for this: `Evidence` (`domain/findings/models.py`) is the same
type `FindingEngine` has always produced, extended with the smallest set of fields that make it
traceable.

**`Evidence` extension.** Four new optional fields:

| Field | What it is |
|---|---|
| `id` | Deterministic — `"FS-001-EV-1"`, `"FS-001-EV-2"`, ... (`utils/ids.py`'s `evidence_id`) — stable across identical re-runs, never random. |
| `source` | Normalized to the same vocabulary the infrastructure graph uses: `"dns"`, `"rdap"`, `"certificate_transparency"`, `"asn"`, `"target"`, `"derived-from-observation"`, plus two evidence-only sources that aren't provider calls at all — `"url_semantics"` (the URL-structure analyzer) and `"model"` (a statement about the system itself, e.g. the "no findings" summary). Previously `"crt_sh"`/`"graph"` — normalized as part of this milestone; see `TestEvidenceSourceNormalization` in `tests/test_evidence_traceability.py`. |
| `entity_id` / `relationship_id` | Cross-references this evidence to the exact `InfrastructureNode`/`InfrastructureEdge` id it's actually about, when — and only when — a real graph entity backs it. Both stay `None` for evidence that isn't backed by a graph entity (a URL-semantics observation about the hostname string itself, for instance) — never a fabricated link. |
| `observed_at` | The one additional timestamp evidence needs of its own — a point-in-time provider observation, not a range. Deliberately **not** duplicating `first_seen`/`last_seen`: once `entity_id`/`relationship_id` identifies the graph entity, that entity's own timestamps already carry the range: duplicating it on the evidence item too would let the two silently drift. |

`FindingEngine` (`services/findings/engine.py`) is the only place `Evidence` is constructed, and only
sets `entity_id`/`relationship_id`/`observed_at` where there's a genuine, already-existing graph
node/edge to point at — e.g. a "Recently Registered Domain" finding's `domain_age` evidence points at
the subject domain node with `observed_at` from RDAP's own `retrieved_at`; a "Structurally Similar
Domain Cluster" finding's `related_domain` evidence points at the actual sibling node *and* the real
`structurally_identical_to` edge between them, with `observed_at` from that edge's own `first_seen`.
A "Brand Impersonation Pattern" finding's `lexical_match` evidence (a URL-semantics observation about
a matched brand token, not a graph fact) leaves all three `None` — honestly, not as an oversight.

**Report consistency.** `ReportBuilder.build()` still does `evidence=list(finding.evidence)` — the
exact same `Evidence` objects, unchanged, just copied into a `ReportFinding`. There is no second
evidence-generation path; `TestReportEvidenceConsistency` in `tests/test_evidence_traceability.py`
asserts a completed investigation's findings and its generated report's findings carry byte-identical
evidence.

**Wire contract.** `EvidenceSchema` (`api/schemas/investigation.py`) and the report's
`ReportEvidenceSchema` (`api/schemas/report.py`) both expose `id`/`observedAt`/`entityId`/
`relationshipId` alongside the existing `type`/`label`/`value`/`source`, on every route that already
carries `response_model_exclude_none=True` — a genuinely-absent field is omitted from the JSON
entirely, never serialized as `null`. (An earlier bug in this same milestone's comparison endpoint —
fixed before this one shipped — is the reason that discipline is called out explicitly here: see
`api/routes/investigations.py`'s compare route, which was missing this exact flag.)

**Missing-reference handling.** Nothing here validates `entity_id`/`relationship_id` against a graph
at construction time — they're only ever set from a graph `FindingEngine` already has in hand, so
they're correct by construction for the investigation that produced them. A frontend evidence row is
still the one place that actually *looks the reference up* (against whichever graph happens to be
displayed), and that lookup must degrade to "reference not found" rather than a broken link or a
crash if it's ever pointed at a different graph — see `lib/evidence-view.ts`'s
`resolveGraphReference` in the frontend repo, and `TestMissingGraphReference` here, which documents
why `Evidence` itself places no such constraint.

**Assessment Center is not a new model.** Every number the Assessment Center (see the frontend
README) shows — evidence counts, provider availability, evidence coverage, the finding support
matrix — is derived entirely from data this backend already returns (`findings`, `diagnostics`,
`evidenceCoverage`, `infrastructureGraph`, `graphContextStrength`). No new endpoint was added for it,
and none was needed: it's a frontend view-model over the existing `InvestigationResult` contract, not
a service. The Evidence & Assessment Center does not independently infer maliciousness; it organizes
and exposes structured investigation evidence.

## GraphSAGE

`src/ml/graphsage/` turns one investigation's `InfrastructureGraph` into a fixed-size vector
representation of the target domain, using an inductive GraphSAGE model (Hamilton, Ying & Leskovec,
2017). Read this section's last paragraph first if nothing else: **this milestone does not improve,
or claim to improve, phishing detection.** It implements a representation-learning method correctly
and verifiably. Nothing here is fused with a verdict, trained on a phishing label, or exposed through
the API yet.

**Why GraphSAGE, and why inductive matters.** PhishScan's actual workload is: a domain nobody has
ever investigated arrives, its infrastructure graph gets built for the first time, and *something*
has to produce a representation of it immediately — there is no world where a new investigation
target already has a row in a training-time adjacency matrix. A transductive method (a plain GCN,
or any embedding table keyed by node identity) is the wrong shape for that: its parameters are tied
to a fixed graph seen at training time, and it cannot represent a node it didn't see without being
retrained. GraphSAGE instead learns aggregation *functions* — "combine a node's own features with a
sampled summary of its neighbours' features," applied identically regardless of which node it's run
on — so the exact same trained function runs unmodified on a domain that appeared in training and one
that has never been seen anywhere before. That's not a claimed property here; it's what the cold-start
test below exists to demonstrate mechanically.

**Pipeline.**

```
InfrastructureGraph
  -> GraphFeatureEncoder   (features.py — pure Python, no torch)
  -> GraphSAGEInputBuilder (input_builder.py — first place torch appears)
  -> GraphSAGE             (model.py)
  -> target_domain_embedding
  -> GraphEmbeddingResult  (embedding.py)
```

The product/API graph model (`domain.infrastructure` — `InfrastructureGraph`, `InfrastructureNode`,
`InfrastructureEdge`, all described under "Infrastructure graph" above) never contains a tensor and
never imports `torch`. `GraphFeatureEncoder` is the one place that reads a product graph and produces
plain-Python feature data (`EncodedGraph` — dataclasses, floats, ints, tuples); `GraphSAGEInputBuilder`
is the one place that turns that into `torch` tensors. Nothing downstream of the builder ever looks at
an `InfrastructureNode` again. This split exists so the ML layer can be tested, reasoned about, and
versioned independently of the product graph, and so a change to one never silently breaks the other's
invariants.

**Architectural isolation.** `src/ml/` depends only on `domain.infrastructure`. It never imports
`providers/`, `services/enrichment/`, or `services/investigation/` — it has no idea DNS, RDAP, crt.sh,
or Team Cymru exist, and no idea an HTTP request was ever made. It only ever reads an already-built
`InfrastructureGraph`, the same object `services/graph/builder.py` already produces per investigation.
Nothing in `services/investigation/orchestrator.py` or the API calls into `ml/` yet — that integration
is a future milestone's job, not this one's.

**Library choice.** PyTorch Geometric, chosen over DGL after directly testing both in this project's
actual environment rather than assuming: PyG installs on CPU with zero compiled extensions needed for
a custom `MessagePassing` layer (no `torch-scatter`/`torch-sparse` build step), and a live custom
`MessagePassing` subclass was verified end-to-end before committing to the architecture. One graph
learning library only — no DGL anywhere in this tree.

**Node types.** Exactly the six the infrastructure graph already has — no new node type was added for
this milestone: `domain`, `ip`, `asn`, `registrar`, `nameserver`, `tls_certificate`
(`ml/graphsage/features.py::NODE_TYPE_ORDER`). `html_hash`/`favicon_hash` remain unused, same as in
the product graph itself.

**Edge types.** The same seven the graph builder constructs — `resolves_to`, `announced_by`,
`registered_with`, `delegated_to`, `presents_cert`, `shares_san`, `structurally_identical_to`
(`ml/graphsage/features.py::EDGE_TYPE_ORDER`). Message passing is homogeneous (see below), so edge
type isn't a routing decision, but it is preserved: every message carries a learned embedding of its
edge type, added to the neighbour's features before aggregation (`model.py::TypedSAGEConv.message`).

**Heterogeneous graph handling.** This project chose *homogeneous message passing with explicit
type encodings* over a fully heterogeneous stack (separate weight matrices per relation type,
PyG's `HeteroConv`). Node type is a one-hot block inside every node's dense feature vector; edge type
is injected into message passing via a learned per-edge-type embedding, as above. This was the
simpler, more testable option, and defensible at this graph's scale — 6 node types, 7 edge types, at
most a few dozen nodes per investigation — where a fully heterogeneous architecture (separate encoders
and separate conv weights per relation) would add real implementation and testing surface for a
graph this small without a demonstrated need. See `model.py`'s module docstring for the same
reasoning in code.

**Feature schema.** Every node gets one fixed-width dense vector (27 slots,
`features.py::NODE_DENSE_FEATURE_NAMES`) plus four hashed-categorical bucket indices — fixed width
across every node type, so one shared layer stack can process all of them homogeneously; a slot that
doesn't apply to a given node's type is left at `0.0`, never `NaN`, never omitted.

| Group | Fields | Applies to |
|---|---|---|
| Node type | `node_type_onehot[6]` | all |
| Subject flag | `is_subject` | all |
| Hostname shape | `hostname_length_scaled`, `label_count_scaled`, `subdomain_depth_scaled`, `is_punycode` | domain, nameserver |
| Observation age | `has_first_seen`, `observation_age_days_scaled` | all |
| Domain age | `has_domain_age`, `domain_age_days_scaled` (from RDAP-derived metadata) | domain |
| Graph structure | `resolves_to_out_degree_scaled`, `delegated_to_out_degree_scaled` | domain |
| Graph structure | `resolves_to_in_degree_scaled` | ip |
| IP family | `is_ipv6` | ip |
| Announced prefix | `has_prefix`, `prefix_length_scaled` | asn |
| Certificate validity | `has_cert_validity`, `cert_age_days_scaled`, `cert_validity_duration_days_scaled`, `cert_san_count_scaled` | tls_certificate |
| Certificate trust | `is_self_signed` (a raw, directly observed cryptographic property) | tls_certificate |
| DNS operator | `shares_suffix_with_target` (self-hosted vs. third-party DNS) | nameserver |
| Hashed categoricals | `asn_bucket`, `asn_org_bucket`, `registrar_bucket`, `issuer_bucket` | asn, registrar, tls_certificate |

Unbounded counts/durations go through `log1p` before scaling so a handful of outliers can't dominate.
Hashed categoricals are SHA-256-derived indices (never Python's randomized built-in `hash()`, which
would break reproducibility across process restarts) into 256 buckets by default
(`DEFAULT_HASH_BUCKETS`), looked up against `nn.Embedding` tables the *model* owns — this is the
answer to "never encode a raw AS number, IP address, or certificate ID as a scalar feature": those
identities are hashed into a bounded bucket space and go through a learned embedding, they're never
fed to the network as a number the loss could latch onto directly.

**Leakage prevention.** `GraphFeatureEncoder` never reads `InfrastructureNode.severity`, on any node
type, for any reason — not on the subject node (severity there is set *after* the fusion detector
runs; reading it would mean encoding the very verdict this representation is meant to eventually help
produce) and not on sibling nodes (severity there is a hard-coded heuristic marker from the graph
builder, not an organic infrastructure signal). This is a single, uniform rule with no per-type
carve-out, enforced two ways: `tests/ml/test_leakage_policy.py` asserts two graphs identical except
for node severity encode to byte-identical features, *and* an AST-based structural test walks the
encoder's own source looking for any `.severity` attribute access, so the guard holds even against a
future change that reads severity through an indirect path. Every other field the encoder reads is
either a raw, directly-observed infrastructure fact (hostname shape, IP family, ASN/registrar/issuer
identity, certificate validity dates, SAN count, self-signed-ness) or derived purely from the graph's
own structure (degree counts) — never a phishing label, a suspicious-neighbour count computed from
severity, or any classifier output. No training sample's loss ever reads a label either — see
"Training interface" below.

**Temporal reference time.** `GraphFeatureEncoder.encode_graph(graph, reference_time)` keeps a node or
edge only when its `first_seen` is *known* and falls at or before `reference_time` (the boundary is
inclusive). A node/edge with `first_seen is None` is **excluded**: this is a historical
reconstruction, and an entity carrying no observation date proves nothing about the instant being
reconstructed. Admitting it — which is what this did previously, reasoning that `None` isn't evidence
of a *future* observation — made "we don't know when this was seen" resolve as "it was present at
every instant in history", so evidence of unknown vintage sat in a past reconstruction
indistinguishable from evidence that genuinely predated it, and any leakage it carried was
unattributable afterwards. Exclusions are counted (`EncodedGraph.excluded_node_count`,
`TemporalFilterResult.excluded_node_count`) rather than hidden, so a thinned sample is visible.
This filtering applies to historical reconstruction only: the live investigation graph is built by
`GraphBuilder.build`, which never consults `is_observed_by`, so an entity whose provider reported no
observation time still appears normally in the current graph and the API response. Missing timestamps
are never backfilled with a substitute instant — unknown stays unknown.
`tests/ml/test_temporal_leakage.py` proves the future-node case deterministically (a graph with a node
timestamped after `reference_time` produces the identical embedding whether or not that node is
present at all, plus a negative control), and
`tests/ml/dataset/test_unknown_timestamp_leakage.py` proves the unknown-timestamp case. This is still
not a fully general point-in-time replay engine: the subject domain node's own `first_seen` is always
"when the graph was built," and several enrichment-derived fields don't carry per-observation
timestamps precise enough for exact historical reconstruction. What the change above fixes is the
*direction* of the residual error — an unknown timestamp now shrinks the historical graph rather than
silently enlarging it.

**Neighbour sampling.** `sampling.py::sample_neighbors` is a bounded, deterministic, per-layer sampler:
for every node acting as a message target, at most `fanout_per_layer[layer]` incoming edges are kept,
sampled uniformly without replacement from a seeded `torch.Generator`; a node with fewer neighbours
than the fanout keeps all of it. It's a simplified single-graph sampler suited to this project's actual
graphs — a few dozen nodes per investigation — not PyG's `NeighborLoader`, which targets planet-scale
graphs with shared adjacency across millions of nodes. Reordering a node's incoming edges never changes
the sampled set's *statistics* and never changes the model's output for a fixed seed — mean aggregation
over the result is order-independent by construction (`tests/ml/test_model.py`'s permutation-invariance
test, and `tests/ml/test_sampling.py`).

**Cold-start behaviour.** `GraphSAGEInferenceService.embed()` never does a training-time lookup of the
target node by ID — every call runs the full encode → build → forward pipeline from scratch against
whatever graph it's given. `tests/ml/test_inference.py` trains on graphs built entirely from domains
`{A, B, C, D}` and then runs inference on domains `{X, Y, Z}` that never appeared anywhere during
training, asserting the pipeline succeeds and produces a correctly-shaped, finite embedding with no
special-casing anywhere in the inference path. This is the actual proof of "inductive," not a claim
about the architecture in the abstract.

**Sparse graph behaviour.** A subject node with zero neighbours, one neighbour, or thirty neighbours
all produce a finite, correctly-shaped embedding with no crash and no `NaN`/`Inf`
(`tests/ml/test_model.py::TestZeroAndSparseNeighbourhoods`,
`tests/ml/test_inference.py`'s sparse-graph cases). Sampling never invents a neighbour that doesn't
exist in the graph — a node with fewer neighbours than the configured fanout simply keeps every real
edge it has (see `sampling.py` above); there is no padding, no synthetic self-loop injection beyond
what `lin_self` already provides architecturally, and no fabricated edge of any kind.

**Model architecture.** `model.py::GraphSAGE` is a stack of `num_layers` (default 2) `TypedSAGEConv`
layers, each doing `relu(lin_self(x) + lin_neighbor(mean_aggregate(messages)))` — mean aggregation is
a valid permutation-invariant *set* aggregator, so the result never depends on the order edges appear
in. `GraphSAGEConfig` (frozen, validated) exposes `num_layers`, `fanout_per_layer` (must have one entry
per layer), `hidden_dimension` (32), `embedding_dimension` (16), `categorical_embedding_dim` (8),
`hash_buckets` (256), and `seed` (1337) — these are reasonable defaults for a correct baseline, not the
product of hyperparameter tuning. The model never seeds any RNG itself; `ml.graphsage.seeding.seed_everything(seed)`
is the caller's job, called before construction wherever reproducibility matters (every test in
`tests/ml/`, `GraphSAGETrainer`, `GraphSAGEInferenceService`'s fallback model).

**Embedding output.** `GraphSAGEInferenceService.embed(graph, reference_time)` returns a
`GraphEmbeddingResult` (frozen Pydantic model): `target_node_id`, `embedding` (a plain `list[float]` of
length `embedding_dimension`), `graph_context_strength` (the same `[0, 1]` signal
`GraphContextCalculator` already computes for the product pipeline — reused, not reinvented, and
computed over the full, non-temporally-filtered graph, a deliberate simplification documented in
`inference.py`), `reference_time`, and a `metadata` dict (node/edge counts, how many were excluded as
future, model config, inference duration — observability only, never parsed downstream). Per the
milestone's explicit naming rule, this is never called or treated as a "confidence," and there is no
phishing-probability field anywhere in this result.

**Training interface.** `training.py::GraphSAGETrainer.train(samples)` trains a fresh model; loading a
dataset (PhishTank, OpenPhish, or anything else) is deliberately not this module's job —
`TrainingSample` is a plain container of `(graph, reference_time, label)` the caller fills in from
wherever it likes. `label` exists purely for interface forward-compatibility with a future supervised
milestone; the loss function never reads it. The actual objective is the unsupervised GraphSAGE
proximity loss from the original paper, adapted to a batch of several small, disjoint
per-investigation graphs rather than one shared graph: for each sample's target embedding, the
positive context is the mean embedding of its directly-connected neighbours in the *same* graph, and
the negative context is another sample's target embedding drawn from the same batch. A sample with
zero neighbours contributes no positive term but is still embedded and still usable as another
sample's negative — handled explicitly, not silently dropped. `TrainingResult.metadata` records
`labels_provided` purely for transparency about what data was *available*, never what was *used*.

**Inference interface.** `inference.py::GraphSAGEInferenceService(config=None, model=None, ...)` —
construct once, call `.embed(graph, reference_time, model=None)` per investigation. If no model is
supplied anywhere (not to the constructor, not to the call), the service constructs a freshly
initialized, deterministically seeded model rather than raising — the embedding produced is
structurally valid but carries no learned signal until a real trained checkpoint is supplied. This is
what keeps the service usable standalone in tests and in any environment that hasn't loaded a trained
model; it is not a claim that an untrained model's output means anything.

**Model serialization.** `model_store.py::GraphSAGEModelStore` writes two files per checkpoint:
`<path>.pt` (just `model.state_dict()` — a plain dict of tensors, nothing else) and `<path>.json`
(format version, the exact `GraphSAGEConfig` needed to reconstruct the architecture, a save timestamp,
and caller-supplied `extra` metadata — training sample count, never labels or raw graph data). Loading
uses `torch.load(..., weights_only=True)`, PyTorch's safe-loading mode that refuses to unpickle
anything beyond tensors and basic containers — a full pickled `nn.Module` is never saved or loaded,
which is the genuinely unsafe pattern (arbitrary code execution on load) this deliberately avoids.
`CHECKPOINT_FORMAT_VERSION` versions the file format itself; `load_model` rejects an unrecognized
version rather than guessing. **No trained checkpoint is committed to this repository** — see
`.gitignore`/`.dockerignore` below. Tests exercise the full save/load round trip against a tiny,
freshly-initialized model written to a temporary directory, never a committed artifact.

**Reproducibility.** `ml.graphsage.seeding.seed_everything(seed)` seeds Python's `random`, NumPy, and
PyTorch's RNGs. It's best-effort, not a guarantee of bit-identical output across different hardware,
PyTorch versions, or CPU thread counts — floating-point reduction order can still vary at that level —
but does guarantee determinism for the same seed on the same machine/environment, which is what every
test in `tests/ml/` relies on. No component seeds itself internally; seeding is always the caller's
explicit choice.

**CPU performance.** Measured on this project's development machine, single-threaded CPU, no GPU:

| | Nodes | Feature encode + tensor build | Inference (encode → embed) |
|---|---|---|---|
| Tiny graph | 2 | ~0.1–0.2ms | ~80ms (includes one-time model construction) |
| Medium/stress graph | 201 | ~2–3ms | ~9ms |

These are measurements printed by `tests/ml/test_performance.py` (`pytest -s`), not asserted
thresholds — CI hardware varies too much for a hard latency budget to mean anything portable. The
tiny-graph number above is dominated by constructing a fresh `GraphSAGE` model (parameter
initialization, embedding table allocation) the first time `GraphSAGEInferenceService` is used without
a supplied model; a service reused across investigations, or one holding a loaded checkpoint, pays
that cost once, not per call — the medium-graph number, measured second, shows the same pipeline at
~9ms once that one-time cost is out of the way.

**CPU requirements and dependencies.** `torch==2.13.0+cpu` and `torch_geometric==2.8.0.post1`, both
CPU-only — `requirements.txt` pins the `+cpu` local-version-suffixed wheel from PyTorch's own CPU index
(`--extra-index-url https://download.pytorch.org/whl/cpu`) specifically so this can never silently
resolve to PyPI's much larger default CUDA build, even with that extra index in play. No CUDA library
is ever pulled in. `torch.cuda.is_available()` is never consulted anywhere in this codebase; every
tensor and every model parameter is CPU by construction, and `tests/ml/test_model.py` asserts exactly
that.

**Container implications.** The Dockerfile itself didn't need to change — `pip install -r
requirements.txt` already honors an embedded `--extra-index-url` line, so the CPU wheels install the
same way inside the image as in a local venv, and no CUDA build is ever pulled in (the point of the
`+cpu` pin). What *does* change honestly: `torch` and `torch_geometric` are large libraries even in
their CPU-only form, and the final image grew from roughly 150-200MB to **~1.15GB**
(`podman images`), almost entirely the single venv-copy layer that now includes them and their own
dependencies (`numpy`, `sympy`, `networkx`). This is a real, meaningful size increase worth knowing
about before deploying this image anywhere size-constrained — it is not something to gloss over as
negligible. Rebuilt and verified end-to-end with Podman: the image builds clean, starts as the
existing non-root `phishscan` user, reaches Podman's `healthy` state on the existing
`/api/v1/health` check, and a synthetic `GraphSAGEInferenceService.embed()` call run *inside* the
running container (Python 3.12, the actual deployment interpreter — see "Reproducibility" above for
why that matters) succeeds and produces a 16-dimensional embedding with zero `torch.jit.script`
deprecation warnings, confirming that warning is specific to this project's Python 3.14 local dev
environment and not a concern in the deployed container.

None of the above is a phishing-detection result on its own. The GraphSAGE encoder above is
inductive; the sections below add a *training* pipeline on top of it — but see the very next section
for exactly what "training" does and doesn't mean here yet.

## Temporal dataset & training pipeline

`src/ml/dataset/` builds temporal training samples for `ml.graphsage` and trains a graph-only
classifier on them, to answer one specific research question:

> **Does infrastructure-graph information alone provide useful predictive signal for phishing URL
> detection?**

Four things to be explicit about before anything else, because they shape how every number below
should be read:

1. **The GraphSAGE encoder is inductive** — see "GraphSAGE" above; nothing in this section changes
   that. Training a classification head on top of it doesn't make the encoder transductive.
2. **This is a graph-only experiment, separate from the eventual hybrid detector.** `GraphOnlyModel`
   (below) exists purely to measure the graph representation's own signal. It is not wired into
   `services/detection/`, not exposed through the API, and not a preview of what the shipped fusion
   detector will look like — that's a later milestone's job.
3. **No performance number in this codebase is a real result.** This repository ships no actual
   phishing/legitimate dataset — every test and example run here uses a small, checked-in synthetic
   fixture (`tests/ml/dataset/fixtures.py`), never real data. See "Dataset architecture" below for
   exactly what would need to be supplied to run a real experiment.
4. **Live enrichment cannot reconstruct historical infrastructure state.** DNS/RDAP/crt.sh/Team Cymru
   answer "what's true right now"; this repository has no historical enrichment archive to query
   instead. See "Historical enrichment limitation" below — this is a real methodological constraint,
   not a solved problem with an inconvenient caveat attached.

### Dataset architecture

```
Raw Dataset (adapters/)
    -> DatasetProvider.load()          RawSample        — source-shaped, unnormalized
    -> normalize.normalize_sample()    NormalizedSample — production URL normalization + canonical label
    -> dedup.deduplicate()             NormalizedSample — true repeats only removed
    -> TemporalSampleBuilder.build()   GraphSample       — graph_at_time() applied
    -> splits.chronological_split()    train / validation / test
    -> ml.graphsage training / evaluation
```

`GraphSample` (`ml/dataset/types.py`) is the object everything downstream consumes: `sample_id`,
`target_domain`, `reference_time`, `reference_time_confidence`, `label`, `graph`
(an `InfrastructureGraph` — see "Infrastructure graph" above, never a second graph schema), `source`,
`source_id`. It never duplicates the product graph model; it composes it.

The ML training code never loads a CSV or a raw feed directly — that's `adapters/`' job
(`DatasetProvider.load() -> list[RawSample]`), kept deliberately separate so the training pipeline
only ever sees normalized, typed samples.

### Supported dataset adapters — and a real gap worth stating plainly

Three sources were named for this milestone: PhishTank, OpenPhish, and the UCI Phishing Websites
dataset. Inspecting them turned up a genuine problem, not just an integration detail:

| Adapter | Format | Timestamps | Labels |
|---|---|---|---|
| `adapters/phishtank.py` | local CSV export (`phish_id,url,submission_time,...`) | per-record (`submission_time`) → `SOURCE_TIMESTAMP` | phishing-only |
| `adapters/openphish.py` | local free-feed text file, one URL per line | none at all → `COLLECTION_TIME` | phishing-only |
| `adapters/uci_phishing.py` | — | — | **unsupported**: ships pre-extracted numeric features, no raw URL, no timestamp — structurally incompatible with a URL-normalization + temporal-graph pipeline. `load()` always raises `DatasetError(UNSUPPORTED_SOURCE_FORMAT)` with the full explanation, rather than silently returning nothing |
| `adapters/generic_csv.py` | configurable CSV (`GenericCsvColumns`) | optional per-record column | either polarity, via `labels.py`'s alias table |

**Neither PhishTank nor OpenPhish contains a single legitimate-URL example** — both are phishing-only
feeds. Combined with the UCI dataset being unusable outright, none of the three originally-named
sources can supply the legitimate half of this binary task. A real training run needs a
separately-sourced set of legitimate URLs (e.g. a labeled Tranco/majestic-million subset) loaded
through `generic_csv.py`. This is documented rather than worked around by fabricating legitimate
examples.

Every adapter is **off by default** and requires an explicit local file path
(`ml/dataset/config.py::DatasetPipelineConfig`, read from `PHISHSCAN_ML_<SOURCE>_ENABLED` /
`PHISHSCAN_ML_<SOURCE>_PATH`) — nothing here ever downloads a dataset automatically, and a stray
`ENABLED=true` with no path stays inert rather than trying to load from nothing.

### Canonical labels

Exactly two: `Label.LEGITIMATE` / `Label.PHISHING` (`ml/dataset/labels.py`). Every source's own label
vocabulary (`"phish"`, `"bad"`, `"1"`, `"benign"`, `"0"`, ...) is mapped onto these two through one
alias table; an unrecognized raw label raises rather than being guessed into a class. No third class
exists anywhere in this pipeline.

### Temporal reference time

Every sample has a `reference_time`: "what information would have been available when the system
made a decision", never today's clock. `normalize.py` sets it from a source's own per-record
timestamp when one exists (`observed_at` → `TemporalConfidence.SOURCE_TIMESTAMP`); when a source has
no timestamp (OpenPhish's free feed), it falls back to when the pipeline run loaded the record
(`collected_at` → `TemporalConfidence.COLLECTION_TIME`) — and says so explicitly, per-sample, rather
than silently treating both cases the same. `splits.py`'s primary chronological split excludes
`COLLECTION_TIME` samples by default (they'd dress up an arbitrary loading order as a temporal
signal); a caller can opt in explicitly with `include_collection_time_samples=True` if that tradeoff
is acceptable for a specific run.

### Temporal split strategy

The **primary evaluation is chronological**, never a random split — `splits.chronological_split`
partitions samples into TRAIN / VALIDATION / TEST using two half-open boundaries on `reference_time`:

```
reference_time <= train_end                          -> TRAIN
train_end      <  reference_time <= validation_end    -> VALIDATION
validation_end <  reference_time                       -> TEST
```

Half-open by construction, so no sample can land in two partitions. Boundaries can be supplied
directly (`TemporalSplitConfig`) or derived from a dataset's own time coverage
(`splits.derive_boundaries_from_distribution`, picking the boundary at a given quantile of the
*eligible* samples' timestamps) — the "use the actual dataset time coverage" approach this
milestone's spec asks for, rather than an arbitrary fixed date chosen without looking at the data.

### The `graph_at_time` concept

`ml.dataset.temporal.graph_at_time(graph, reference_time)` restricts an `InfrastructureGraph` to
nodes/edges *proven* observed at or before `reference_time` — an unknown `first_seen` is excluded,
not admitted; see "Temporal reference time" above — the product-graph-level counterpart to
`GraphFeatureEncoder`'s own filtering, both built on the exact same `is_observed_by` rule
(`ml/graphsage/features.py`) so there's one definition of "observed by time T" in the codebase, not
two that could drift apart. `TemporalSampleBuilder` (`temporal.py`) is the pipeline stage that applies
it: it asks a `GraphProvider` for *some* graph for a sample's target domain — which may legitimately
contain evidence from any time, including the future relative to that sample's `reference_time` — and
`graph_at_time` cuts it down to what was actually knowable. A sample whose target domain doesn't
survive that filter (e.g. its own node is future-dated) is skipped, not silently kept with a missing
target.

### Leakage prevention

This milestone's spec calls out four concrete leakage patterns; here's how each is prevented, not just
described:

- **A future observation influencing an earlier sample.** Prevented structurally by `graph_at_time`,
  applied inside `TemporalSampleBuilder` for every sample — never optional, never a separate manual
  step a caller could forget. `tests/ml/dataset/test_temporal.py` includes the adversarial case: a
  future-dated node/edge that the filtered graph must not contain, plus a negative control proving the
  same evidence *would* have been included at a later `reference_time` (so the positive test isn't
  vacuous).
- **An observation of unknown vintage treated as historical.** An entity whose `first_seen` is unknown
  is excluded from every historical reconstruction — it cannot be shown to have existed at
  `reference_time`, and admitting it would make it indistinguishable from evidence that genuinely
  did. `tests/ml/dataset/test_unknown_timestamp_leakage.py` is the adversarial case: an undated
  observation absent from a 2026 reconstruction, against a byte-identical graph whose only difference
  is a known 2024 timestamp, which is present.
- **A feature computed from all observations through "now" instead of through T.** `GraphFeatureEncoder`
  (see "GraphSAGE" above) re-applies the identical `is_observed_by` filter during feature encoding —
  belt-and-suspenders with `graph_at_time`, not a second independent implementation of the rule.
- **A graph built once from the full dataset then sliced incorrectly.** Never happens — there is no
  "full dataset graph" anywhere in this pipeline; every `GraphSample` carries its own independently
  filtered `InfrastructureGraph`.
- **A label influencing a graph feature.** `GraphFeatureEncoder` never reads `.label` (or `.severity`
  — see "GraphSAGE" above) on anything; `ml.dataset.cold_start`'s stratification logic — the other
  place a label could plausibly leak in via evaluation grouping — is verified the same way,
  behaviorally (label doesn't change a sample's cold-start group) and structurally (an AST walk over
  `cold_start.py` confirming `.label` is never accessed in code, only in documentation prose).

### Split overlap diagnostics

A purely temporal split can still put the same infrastructure — even the same target domain, observed
twice — on both sides of a boundary; that's not automatically invalid (a production system legitimately
re-encounters previously-seen infrastructure), but it must be *measured*, never silently ignored or
removed. `ml.dataset.overlap.compute_overlap_diagnostics(train, validation, test)` reports, for every
split pair, shared/left-only/right-only counts and a Jaccard index across five dimensions: target
domain, IP, ASN, certificate, nameserver. Nothing here deduplicates or rebalances a split based on this
— it's purely a reporting diagnostic, written into every experiment's `split_summary.json` artifact.

### Cold-start / sparse-graph evaluation groups

`ml.dataset.cold_start` stratifies test-set samples by their target domain's neighbour count —
`ZERO` / `SPARSE` / `MEDIUM` / `DENSE` — using either fixed, documented thresholds
(`ColdStartThresholds`, defaults `sparse_max=2`, `medium_max=5`) or thresholds derived from a real
dataset's own neighbour-count quantiles (`derive_thresholds_from_distribution`). Never based on the
label. `run_experiment` reports the graph-only classifier's metrics separately for each group
(`ExperimentResult.test_metrics_by_cold_start_group`) — this is the diagnostic a later
confidence-aware fusion gate needs: how the graph representation performs on a domain we know almost
nothing about, versus one with a rich infrastructure footprint, reusing the same
`GraphContextCalculator` the live investigation pipeline already computes per investigation
(`services/graph/context.py`) rather than a second implementation.

### `GraphOnlyModel` — the graph-only classifier

`ml/graphsage/classifier.py`: a `GraphSAGE` encoder plus a small MLP head (`GraphOnlyClassifier`,
default 16 hidden units), trained end-to-end. Its input is **only** the GraphSAGE target embedding —
never URL lexical features, page content, or a Transformer/semantic embedding, and never the label as
an input feature. The name is deliberate: `GraphOnlyModel`, not `PhishingClassifier` or anything that
could be mistaken for a shipped product component. `forward()` returns a raw logit;
`predict_proba()` returns a `[0, 1]` **probability** — never called a "confidence" (see "GraphSAGE"
above's naming convention, which this follows) — until this or a later milestone specifically
evaluates calibration.

**Training** (`ml/graphsage/supervised_training.py::GraphOnlyTrainer`, distinct from
`ml.graphsage.training.GraphSAGETrainer`'s unsupervised proximity loss, which still never reads a
label by design): a standard supervised loop — configurable `learning_rate`, `weight_decay`, `epochs`,
`batch_size`, `early_stopping`/`patience`, `random_seed`. Class imbalance is handled via
inverse-frequency **per-sample loss weighting** (`weight = total / (2 × class_count)`), not
oversampling — oversampling changes the effective training distribution in a way that's easy to get
wrong silently; a weighted `BCEWithLogitsLoss` is simpler to reason about and to test. Early stopping
monitors **validation loss**, never a thresholded metric like F1 — the decision threshold doesn't
exist yet at that point in the pipeline (see below). TRAIN fits the model; VALIDATION selects the best
checkpoint; **TEST is evaluated exactly once**, after the threshold is already frozen — never used to
make any decision during training.

### Metrics

`ml/graphsage/metrics.py` — pure Python, no `sklearn`/`numpy` dependency of this project's own (see
"CPU requirements" below). Reports precision, recall, F1, ROC-AUC, PR-AUC (trapezoidal-rule, a
documented approximation of "true" average precision — see the module docstring), a full confusion
matrix, and class counts. **Accuracy is deliberately not the headline metric** — phishing datasets are
routinely imbalanced, and accuracy rewards a model that just predicts the majority class;
`tests/ml/test_metrics.py` includes a concrete case showing 90% accuracy alongside 0% recall on a
9:1-imbalanced set, precisely the failure mode this project reports around rather than behind.

### Threshold selection

Kept strictly separate from the model's raw output — `0.5` is never treated as a scientifically
special cutoff. `ml/graphsage/threshold.py::select_threshold` runs against **validation-split**
probabilities only, under one of two documented criteria: `MAX_F1` (this pipeline's default — the
threshold maximizing validation F1) or `TARGET_RECALL` (the highest threshold that still meets a
caller-specified recall floor, maximizing precision subject to that constraint;
`target_recall_achieved` reports honestly if the floor genuinely couldn't be met — degenerate only
when a validation split has zero examples of the positive class). Whichever threshold is chosen is
then **frozen** before the test set is ever scored.

### Checkpoint handling

`GraphSAGEModelStore` (see "GraphSAGE" above) is extended, not replaced — `save_classifier`/
`load_classifier` persist a `GraphOnlyModel` through the identical two-file, safe-loading format
(`state_dict` + JSON metadata sidecar, `torch.load(..., weights_only=True)`, never a pickled
`nn.Module`), distinguished from a plain encoder checkpoint by a `model_kind` field so the two loaders
can't cross-load each other's files. Metadata includes the format version, the exact `GraphSAGEConfig`
and `classifier_hidden_dimension` needed to reconstruct the architecture, a save timestamp, and
caller-supplied `extra` metadata (experiment ID, dataset description, split sample counts, the
selected threshold — never labels or raw graph data). `run_experiment` always saves the **best
validation checkpoint** (the state early stopping already selected), not the final epoch's weights.
No trained checkpoint is committed to this repository, ever — see `.gitignore` below.

### Experiment artifacts

`ml.dataset.artifacts.write_experiment_artifacts` writes one structured, reproducible directory per
run:

```
artifacts/experiments/<experiment-id>/
    config.json             ExperimentConfig — every seed, every boundary, every hyperparameter
    metrics.json            test metrics, overall and by cold-start group
    confusion_matrix.json   the test-set confusion matrix at the frozen threshold
    split_summary.json      split boundaries, per-split counts, overlap diagnostics
    feature_schema.json     the exact node feature schema this checkpoint expects
    model_metadata.json     epoch-by-epoch training history, chosen threshold, CPU timings
    model.pt / model.json   the trained GraphOnlyModel checkpoint (GraphSAGEModelStore)
```

`ExperimentConfig` (`ml/dataset/experiment.py`) is built to make every run reconstructable: it forces
`encoder_config.seed`, `training_config.random_seed`, and its own `random_seed` to be the *same* value
(refusing construction otherwise) so there's one seed to record, not several that could silently drift
apart — that seed, via `ml.graphsage.seeding.seed_everything`, covers Python/NumPy/PyTorch together,
and the identical value also seeds graph-neighbour sampling (`GraphSAGEConfig.seed`). Nothing under
`artifacts/` is ever committed — see `.gitignore` below.

### Historical enrichment limitation

Even with a real, timestamped URL dataset, this pipeline still cannot honestly reconstruct
**historical** DNS/RDAP/certificate-transparency state for an arbitrary past date — this repository
has no historical enrichment archive, and live lookups only ever describe today. This is represented
explicitly, not hidden, via the `GraphProvider` seam (`ml/dataset/graph_provider.py`):

- `SyntheticGraphProvider` — a fixed in-memory lookup table, fully deterministic and offline. The only
  provider this milestone's automated tests use.
- `services.graph.live_graph_provider.LiveEnrichmentGraphProvider` — wraps the real
  `EnrichmentService` + `GraphBuilder` to build a graph from **today's** live state. Deliberately kept
  under `services/graph/`, not `ml/dataset/`, so the dataset package itself never imports a provider or
  the enrichment service (see "Architectural isolation" below). Every node/edge it produces gets
  `first_seen` set to when the lookup actually ran — so for a genuinely historical `reference_time`,
  `graph_at_time` correctly and conservatively filters most or all of that evidence back out, the same
  way it would treat any other future-dated observation. That's not a bug in the filter; it's the
  filter doing exactly what it should when handed evidence that doesn't describe the requested time.
  This provider is therefore only meaningful for samples whose `reference_time` is close to "now" —
  not for a rigorous historical backtest, which nothing in this codebase can currently perform
  honestly. `tests/test_live_graph_provider.py` demonstrates this directly, against the same mock
  providers every other provider-facing test in this project uses (no real network access).

### Architectural isolation

`ml/graphsage/` (the representation-learning core) is unchanged: it still never imports `providers/`,
`services/enrichment/`, or `services/investigation/`. `ml/dataset/` is a different layer with two
narrow, deliberate, documented exceptions to that isolation — both pure functions, neither pulling in
any I/O:

- `services.investigation.url_normalization.normalize_url`, reused (never reimplemented) so
  training-time URL canonicalization can never drift from what a live investigation does.
- `services.graph.context.GraphContextCalculator`, reused for cold-start stratification — the same
  precedent `ml.graphsage.inference` already set for `graph_context_strength`.

`ml/dataset/` depends on `ml/graphsage/` (for `is_observed_by`, the model, the trainer); the reverse
is never true — `ml/graphsage/` has no notion of splits, sources, or experiments.

### CPU performance

Measured against `tests/ml/dataset/fixtures.py`'s synthetic dataset (25 samples) on this project's
development machine, single-threaded CPU, no GPU — **timings only, not a claim about production
request latency**, and kept explicitly separate from external enrichment latency (a live
`LiveEnrichmentGraphProvider` call is bounded by the same provider timeouts documented under
"Enrichment" above, not by anything in this section):

| Stage | Observed |
|---|---|
| Dataset normalize (25 raw samples) | ~0.7ms |
| Dedup | ~0.1ms |
| Graph-sample construction (`TemporalSampleBuilder`, `graph_at_time` included) | ~0.4ms |
| Chronological split | ~0.1ms |
| Training, 6 epochs / 16 train samples (`GraphOnlyTrainer`) | ~140ms total, ~15-23ms/epoch |
| Validation-set evaluation (5 samples) | ~5ms |
| Test-set evaluation (4 samples) | ~4ms |
| Single-target inference | ~1ms |

As with the plain encoder's own timings above, the very first inference call in a process pays a
one-time model-construction cost; a service reused across calls, or one holding a loaded checkpoint,
pays that once, not per call.

### CPU requirements and new dependencies

**No new dependencies were added for this milestone.** `ml/dataset/` and the additions to
`ml/graphsage/` (`classifier.py`, `metrics.py`, `threshold.py`, `supervised_training.py`, the
`model_store.py` extension) are built entirely from the standard library plus the `torch`/
`torch_geometric` already pinned for the GraphSAGE encoder — no `sklearn`, no `numpy` import of this
project's own (metrics are pure Python; see "Metrics" above), no new CSV/dataset library beyond the
standard library's own `csv` module.

## Semantic Transformer

`src/ml/semantic/` is the independent URL-semantic branch — a second, architecturally separate
modality alongside GraphSAGE, existing to answer one narrow research question:

> How much predictive signal is present in the URL string itself?

**This is not the graph branch with a different encoder bolted on — it is a genuinely separate
codebase that happens to reuse the same dataset/split/evaluation *infrastructure* where that reuse
was explicitly required.** `ml/semantic/` never imports `ml.graphsage`, `providers/`,
`services/enrichment/`, or the investigation orchestrator; the model never receives a graph, an IP,
an ASN, a certificate, a registrar, a nameserver, or a graph-context number of any kind — there is no
code path in this package that could reach one. Two narrow, documented exceptions exist, both
generic utilities rather than graph-specific logic:
`services.investigation.url_normalization.normalize_url` (reused, never reimplemented — required by
this milestone's spec), and, only inside `ml/semantic/experiment.py`,
`ml.graphsage.metrics`/`ml.graphsage.threshold` (label/probability-only evaluation utilities with no
graph knowledge in them at all). `tests/ml/semantic/test_architectural_isolation.py` enforces this
boundary structurally — an AST walk over every file in the package, not a hand-maintained claim —
and fails the moment a new import violates it.

**No fusion. No hybrid classifier. Not wired into the API.** `services/detection/` is completely
untouched by this milestone; the live investigation pipeline still runs its existing mock detectors
regardless of `PHISHSCAN_ENRICHMENT_MODE`. **Semantic-only performance is evaluated independently and
has not yet been fused with the infrastructure graph** — that comparison, and the eventual
context-aware fusion gate, are explicitly the next milestones, not this one.

**Pipeline.**

```
raw URL string
    -> services.investigation.url_normalization.normalize_url   (reused, not reimplemented)
    -> NormalizedUrl.canonical                                   (the model's input string)
    -> ml.semantic.tokenizer.CharTokenizer
    -> ml.semantic.input.SemanticInputBuilder
    -> ml.semantic.model.SemanticUrlEncoder
    -> url_embedding
    -> ml.semantic.classifier.SemanticOnlyClassifier
    -> semantic_logit / semantic_probability
```

**The model's input string.** Exactly `NormalizedUrl.canonical` — the same string a live
investigation already computes, not a second serialization invented for this branch. For
`scheme://hostname[:port]path[?query]`: scheme is lowercased and always present (`http`/`https`
only); hostname is lowercased with a trailing root dot stripped, but **not** IDNA/punycode-encoded by
`normalize_url` itself, so a raw Unicode IDN hostname can reach the tokenizer as literal Unicode; port
appears as `:<port>` only when explicitly non-default; path is preserved verbatim, including case;
query is preserved verbatim when present, prefixed with `?`; **fragment is always dropped** —
`normalize_url` never includes one in `.canonical` at all, since fragments are never sent to a
server, so this branch inherits that omission rather than deciding it separately. No information is
silently added or altered beyond what the production normalizer already does.

**Tokenization strategy — character-level, and why.** URLs have no whitespace and are
punctuation-dense; ordinary word tokenization assumes neither. A trained subword tokenizer
(BPE/WordPiece) needs a training corpus and a fitting step of its own — real complexity for a project
whose actual dataset situation is "no real dataset is configured yet" (see "Temporal dataset &
training pipeline" above, which applies identically here). A pretrained tokenizer would either
download something at runtime (a dependency this project avoids everywhere — see "Security" under
Enrichment) or require vendoring a large static asset this project has no precedent for shipping.
Character-level tokenization needs none of that: a fixed, enumerable vocabulary decided once in code,
no fitting step, no external asset — and it satisfies this milestone's explicit requirement to
preserve structural punctuation (`. / - _ ? = & % :`) for free, since at the character level every one
of those already *is* its own token, nothing collapsed or stripped. `ml/semantic/tokenizer.py`'s
`CharTokenizer` vocabulary: three special tokens (`<pad>`, `<unk>`, `<cls>`) followed by ASCII
lowercase, ASCII uppercase, digits, RFC 3986's reserved/unreserved punctuation, and a literal space —
any other character (including raw Unicode) maps deterministically to `<unk>`, never a crash.

**Sequence length and truncation.** `max_sequence_length = 256` by default (including the leading
`<cls>` token, so 255 characters of URL content) — a real, felt constraint at the character level.
Truncation is deterministic and policy-documented, never silent: `CharTokenizer.encode` keeps the
first `max_sequence_length - 1` characters and drops the rest, never the middle. Because the input
always starts `scheme://hostname...`, truncating from the end preserves the scheme, the full
hostname, and the beginning of the path — at the cost of the path/query tail on the longest URLs.
Every `TokenizedUrl` carries `.truncated`/`.original_length`, and `SemanticOnlyTrainer`/
`run_semantic_experiment` report the truncation rate over an actual run
(`SemanticTrainingResult.train_truncated_fraction`) rather than leaving it an unmeasured effect — see
"Synthetic evaluation" below for an observed (synthetic-only) number.

**Model library and architecture.** Built directly on `torch.nn.TransformerEncoder`/
`TransformerEncoderLayer` — already a dependency via the GraphSAGE encoder's CPU-only `torch` pin —
**not** HuggingFace `transformers` or any pretrained checkpoint. Three reasons, all from this
milestone's own constraints: avoiding a runtime download or a vendored binary asset (see
"Tokenization" above); this project's current image size (~1.15GB) already carries real weight from
`torch`/`torch_geometric`, and a pretrained ecosystem would add more, unavoidably; and there is, today,
no real dataset to fine-tune a large pretrained model against anyway. A small custom encoder needs
zero new dependencies and is exactly sized for what it's being asked to do. Architecture: token
embedding + learned positional embedding → `nn.TransformerEncoder` stack → `<cls>`-token pooling (the
standard BERT-style pattern — a dedicated position the encoder learns to aggregate the whole sequence
into, rather than mean-pooling, which would weight a long URL's many path/query characters the same
as its comparatively few, often more decisive, hostname characters) → `url_embedding`. Default
configuration (`SemanticEncoderConfig`) — a practical baseline, not a tuned architecture:

| | Default |
|---|---|
| `embedding_dimension` | 64 |
| `num_layers` | 2 |
| `num_heads` | 4 |
| `feed_forward_dimension` | 128 |
| `max_sequence_length` | 256 |
| `dropout` | 0.1 |

**`SemanticOnlyModel` — the semantic-only classifier.** `ml/semantic/classifier.py`: the
`SemanticUrlEncoder` plus a small MLP head (`SemanticOnlyClassifier`, default 16 hidden units),
trained end-to-end. Its input is **only** `url_embedding` — never infrastructure/graph features and
never the label as an input feature; `forward()` returns a raw `semantic_logit`, `predict_proba()`
returns a `[0, 1]` **`semantic_probability`** — never called a "confidence" until calibration is
specifically evaluated, which this milestone does not attempt (see "Metrics and calibration" below).
The naming mirrors `ml.graphsage.classifier.GraphOnlyModel` on purpose, without either package
importing the other.

**Dataset reuse and comparability.** The semantic branch operates on `NormalizedSample`
(`ml/dataset/types.py`) directly — no `InfrastructureGraph`, no `GraphProvider`, no `graph_at_time`
step, since a URL string carries no infrastructure to filter. Reusing `NormalizedSample` (rather than
inventing a semantic-specific sample type) is what keeps a `GraphSample` and a `NormalizedSample`
sharing the same `sample_id`/`label`/`reference_time`/`source`/`source_id` identity, so a future
graph-vs-semantic comparison can run on exactly the same underlying samples. `ml.dataset.splits.chronological_split`
— the graph branch's own split function — was made generic (`TemporalLabeledSample`, a structural
`Protocol` requiring only `reference_time`/`reference_time_confidence`/`label`) specifically so both
`GraphSample` and `NormalizedSample` share **one** split implementation rather than two that could
silently diverge; `tests/ml/dataset/test_splits.py::TestSharedAcrossModalities` proves the same
boundaries partition both sample types identically. No new/random split exists for this branch.

**Leakage controls.** The encoder is reproducible from the normalized URL string and model
configuration alone — verified structurally (an AST walk confirming `tokenizer.py`/`input.py`/
`model.py` never read `.label`) and behaviourally (two `NormalizedSample`s with an identical URL but
different label/source/source_id embed identically; the same URL, encoded independently twice with
the same seed, produces bit-identical output) in `tests/ml/semantic/test_leakage.py`. A URL string
carries no time-dependent infrastructure to begin with, so there is no analogue of the graph branch's
future-edge leakage risk — `reference_time` still exists on every sample, purely for split assignment
and experiment bookkeeping, and never influences the encoder's input.

**Cold-start — deliberately not invented.** There is no graph neighbourhood here, so this branch does
not manufacture a `ColdStartGroup` analogue. What it does track, label-independently
(`ml/semantic/url_groups.py`): whether a test sample's target domain was seen during training
(`UNSEEN_TARGET_DOMAIN`), whether the normalized URL exceeds a fixed length threshold (`LONG_URL`,
default 100 characters — independent of `max_sequence_length`), whether the tokenizer actually
truncated it (`TRUNCATED`), and whether its hostname is IDN/punycode (`IDN_PUNYCODE`). These are
independent boolean flags, not mutually-exclusive buckets like the graph branch's cold-start groups —
a URL can be both long and IDN at once — and `run_semantic_experiment` reports test metrics separately
for each non-empty flag group, never using the label to define them.

**Training.** `ml/semantic/training.py::SemanticOnlyTrainer` — deliberately consistent in *technique*
with `ml.graphsage.supervised_training.GraphOnlyTrainer` (inverse-frequency class-weighted loss, early
stopping on validation loss, the same configuration shape: learning rate, weight decay, epochs, batch
size, patience, seed), reimplemented independently rather than imported, since this package doesn't
depend on `ml.graphsage`. TRAIN fits the model; VALIDATION selects the best checkpoint; **TEST is
evaluated exactly once**, after the threshold is already frozen.

**Threshold selection and metrics.** Both reused directly from the graph branch —
`ml.graphsage.threshold.select_threshold` (`MAX_F1` or `TARGET_RECALL`, run on validation
probabilities only, then frozen) and `ml.graphsage.metrics` (precision/recall/F1/accuracy/ROC-AUC/
PR-AUC/confusion matrix, pure Python, no `sklearn`) — see "Threshold selection" and "Metrics" under
"Temporal dataset & training pipeline" above for the full rationale, which applies here unchanged.
Accuracy is still not the headline metric.

**Calibration.** Not attempted here. `semantic_probability` is exactly what `torch.sigmoid` produces
from the classifier's logit — a probability in the technical sense, not a claim that it's
well-calibrated. If calibration is evaluated, it will be a separate, later experiment, not folded into
this milestone.

**Checkpointing.** `ml/semantic/model_store.py::SemanticModelStore` — the identical two-file, safe
`state_dict` + JSON-sidecar format `GraphSAGEModelStore` uses (`torch.load(..., weights_only=True)`,
never a pickled `nn.Module`), an independent implementation rather than an import. Metadata includes
the format version, the exact `SemanticEncoderConfig` and `classifier_hidden_dimension` needed to
reconstruct the architecture, a **vocabulary fingerprint** (a SHA-256 hash of the character set, in
order — `CharTokenizer`'s vocabulary is a fixed constant in code, not a fitted file, so this is what
detects a checkpoint trained against a since-reordered/resized character set, which `load_model`
refuses rather than silently mismatching every character's learned embedding row), a save timestamp,
and caller-supplied `extra` metadata (experiment ID, dataset description, split sizes, selected
threshold). No trained checkpoint is committed to this repository.

**Experiment artifacts.** `ml.semantic.artifacts.write_semantic_experiment_artifacts` writes to the
same `artifacts/experiments/<experiment-id>/` convention the graph branch uses:
`config.json`, `metrics.json` (overall + by URL diagnostic group), `confusion_matrix.json`,
`tokenizer_schema.json` (vocab size, vocab fingerprint, max sequence length), `model_metadata.json`
(epoch history, truncation rate, timings), and `model.pt`/`model.json`. `SemanticExperimentConfig`
forces `encoder_config.seed`, `training_config.random_seed`, and its own `random_seed` to match — one
seed recorded, not several that could drift apart — the same discipline `ExperimentConfig` uses for
the graph branch. Never committed — see `.gitignore` below.

**Synthetic evaluation — clearly labeled, not a benchmark.** This repository ships no real
phishing/legitimate URL dataset (see "Temporal dataset & training pipeline" above; the same gap
applies identically here — none of PhishTank/OpenPhish/UCI supply what this branch would need
either). `tests/ml/semantic/test_end_to_end.py` runs the complete pipeline — a 25-sample synthetic
URL fixture → chronological split → train → validate → test → checkpoint → reload → inference — and
passes, proving the pipeline is wired correctly end-to-end. **No number from that run, or from any
other synthetic run in this codebase, is reported here as a real-world result** — doing so would be
exactly the kind of fabrication this milestone's spec explicitly forbids.

**CPU performance.** Measured on this project's development machine, single-threaded CPU, no GPU —
timings only, explicitly excluding any infrastructure-enrichment latency (this branch performs none):

| Stage | Observed |
|---|---|
| Tokenize + batch-build, 50 URLs | ~0.2ms / ~2.6ms |
| Single-URL encode (forward pass, default config) | ~5ms |
| Single-URL classify (encode + head) | ~13ms |
| Single-target inference (`SemanticUrlInferenceService.predict`, includes one-time model construction) | ~18ms |
| Batch of 32, classify | ~15ms total (~0.5ms/URL) |

As with the graph branch, the first inference call in a process pays a one-time model-construction
cost; a service reused across calls pays that once, not per call.

**CPU requirements and dependencies.** **No new dependencies were added for this milestone either.**
`ml/semantic/` is built entirely from the Python standard library plus the `torch` already pinned for
GraphSAGE — no `transformers`, no pretrained checkpoint, no tokenizer library, no CUDA. Every model
parameter and tensor is CPU by construction, asserted directly in `tests/ml/semantic/test_model.py`
and `test_classifier.py`. The Dockerfile did not need to change; the backend image was rebuilt with
Podman and stayed at the same **~1.15GB** (no size regression — nothing new was added to
`requirements.txt`), reached `healthy`, and ran a synthetic semantic dataset → train → checkpoint →
reload → inference pass successfully inside the running container under Python 3.12.

**A known, harmless warning.** PyTorch's `nn.TransformerEncoder` prints a `UserWarning` about its
nested-tensor "fast path" the first time it runs with a padding mask
(`torch._nested_tensor_from_mask`) — an internal PyTorch optimization notice, not an error, and not
specific to this project's code; it appears in this project's own test output and is left unsuppressed
rather than silently filtered.

## Graph vs. semantic comparison

`src/ml/experiments/` runs both branches — `GraphOnlyModel` and `SemanticOnlyModel` — on the *same*
samples under a controlled protocol, to answer one question:

> On exactly the same samples, under exactly the same split and threshold policy, how does each
> independently-trained branch actually perform, and do their errors overlap or complement each
> other?

**This is explicitly not a fusion milestone.** Nothing here concatenates, weights, gates, or
otherwise combines the two branches' outputs into a verdict — see "What this build deliberately does
not do" below. It produces the descriptive evidence (coverage, per-group metrics, disagreement,
correlation) a *future* fusion milestone would need; that milestone doesn't exist yet, and this
section makes no claim about which modality is better.

**Identical sample/split principle.** Both models are evaluated against samples sharing one identity
end to end: the same `NormalizedSample.sample_id`, the same `Label`, and — critically — **one shared
`chronological_split` call**, not two. `ml.dataset.splits.chronological_split` was generalized (see
"Temporal dataset & training pipeline" above) specifically so both branches consume it directly
rather than each re-deriving train/validation/test boundaries independently, which could otherwise
silently diverge. `tests/ml/experiments/test_experiment.py::TestSharedSplitBoundaries` asserts this
directly: every graph-available train sample is provably a subset of the one shared train partition.

**Sample alignment and the comparison manifest.** `ml.experiments.alignment.align_samples` is the
seam: every `NormalizedSample` is semantic-available by construction (no graph step in that pipeline
at all), but graph-available only if `ml.dataset.temporal.TemporalSampleBuilder` (reused, not
reimplemented) can actually build a `GraphSample` for it. Nothing is silently dropped — a sample the
graph branch can't process stays in `AlignmentResult.normalized_samples_by_id`, just absent from
`graph_samples_by_id`. `ml.experiments.manifest.build_manifest` turns this into one row per test
sample: `sample_id`, `target_domain`, `reference_time`, `label`, `graph_available`,
`semantic_available`, `graph_context_group`, `url_length`, `semantic_truncated` — built *before* any
model runs, so it describes the comparison itself, not a prediction. A deliberately adversarial test
fixture (a `GraphProvider` bug that returns the *wrong* domain's graph for a requested target) proves
the alignment layer catches this rather than silently accepting mismatched data — see
`tests/ml/experiments/test_alignment.py::TestMismatchedSampleFixtureCatchesAlignmentBugs`.

**Coverage.** `ml.experiments.coverage.compute_coverage` reports, for the test split:
`graph_available_count`, `semantic_available_count`, `joint_available_count`, `graph_missing_count`,
`semantic_invalid_count` (always `0` today — every `NormalizedSample` is already valid by
construction; see the module docstring for why), `graph_only_count`, and `semantic_only_count`. **The
primary comparison uses the joint subset** — both models evaluated on exactly the samples both could
process — because that's the only apples-to-apples comparison available; each branch's own
full-coverage metrics are also reported separately (`graph_test_metrics`/`semantic_test_metrics`), so
missing-data effects are visible, never hidden behind a single blended number.

**Common threshold policy.** Both models select a threshold using the *same* criterion
(`ThresholdCriterion.MAX_F1` by default, or `TARGET_RECALL`) — reused directly from
`ml.graphsage.threshold`, never a second implementation — each against its own validation-set
probabilities, then frozen before the test set is scored. Same policy, not necessarily the same
numeric cutoff: two different models with different score distributions aren't expected to land on
an identical threshold, and nothing here forces them to.

**Common metrics.** Precision, recall, F1, accuracy, ROC-AUC, PR-AUC, and the full confusion matrix
(true/false positives/negatives) — reused directly from `ml.graphsage.metrics` for both models, never
a duplicate implementation. Accuracy is still not the headline metric, for the same imbalance-related
reason documented under "Temporal dataset & training pipeline" above.

**Calibration diagnostic (optional, not a claim).** `ml.experiments.stats.evaluate_calibration`
reports a Brier score and reliability-diagram bins for each model's test-set probabilities — a
lightweight, read-only diagnostic, not a calibration framework. Every `CalibrationDiagnostic` carries
an explicit `note`: *"Probability calibration not evaluated as a formal claim — this is a descriptive
diagnostic only."* Neither `graph_probability` nor `semantic_probability` is ever called a
"confidence" anywhere in this package.

**Cold-start stratification, shared across both models.** The graph branch's existing
`ZERO`/`SPARSE`/`MEDIUM`/`DENSE` groups (`ml.dataset.cold_start`, defined from `neighbour_count`
alone, never a label) are computed once, over the joint subset, and applied to **both** models'
predictions on that same grouping — never redefined per model, never influenced by the semantic
model's own behaviour. This answers the two questions this milestone's spec asks for directly: how
semantic detection behaves when graph context is weak, and how much the graph branch's own advantage
(if any) concentrates in domains with rich infrastructure.

**URL length / truncation stratification.** Semantic-model test metrics are also reported separately
for truncated vs. non-truncated URLs (`TokenizedUrl.truncated`, computed from actual tokenizer
behaviour — never inferred from raw character count alone), alongside the overall truncation rate for
the evaluation split.

**Error and disagreement analysis.** `ml.experiments.disagreement.compute_disagreement` categorizes
every joint-subset test sample: graph/semantic false positives and negatives, `both_correct`,
`both_wrong`, `graph_correct_semantic_wrong`, and `semantic_correct_graph_wrong` — the complementarity
signal a future fusion design would need. Complementarity is **measured, never assumed**: identical
predictions from both models produce zero disagreement counts, proving this module reports what's
actually there rather than presupposing the models disagree.

**Output correlation.** `ml.experiments.stats.compute_correlation` reports Pearson correlation,
Spearman rank correlation (reusing `ml.graphsage.metrics.fractional_ranks`, the same tie-handling
rule ROC-AUC already relies on, rather than a second ranking implementation), and a plain prediction
agreement rate between the two models' joint-subset outputs — purely descriptive, deliberately not
over-interpreted into a fusion recommendation here.

**The prediction artifact.** `ml.experiments.predictions.write_predictions_jsonl` writes one JSON
object per joint-subset test sample to `comparison_predictions.jsonl` — `sample_id`,
`target_domain`, `label`, `graph_probability`, `semantic_probability`, `graph_prediction`,
`semantic_prediction`, `graph_context_group`, `url_length`, `semantic_truncated` — the artifact a
future fusion experiment would consume directly, without needing to recompute either model's
inference from scratch.

**Shared experiment configuration.** `ComparisonExperimentConfig` holds the dataset description, both
branches' architecture and training configs, the threshold policy, cold-start thresholds, the
long-URL threshold, and one `random_seed` — enforced (construction fails otherwise) to match
`graph_encoder_config.seed`, `graph_training_config.random_seed`, `semantic_encoder_config.seed`, and
`semantic_training_config.random_seed` exactly, so there is one seed to record for the whole
comparison, never several that could silently drift apart.

**Real-data execution path.** `python -m ml.experiments.compare_modalities` is a genuine,
runnable composition-root script — it wires `ml.dataset`'s adapters (PhishTank, OpenPhish, and an
ad hoc `GenericCsvAdapter` legitimate-URL source via `--generic-csv-name`/`--generic-csv-path`) and a
`services.graph.live_graph_provider.LiveEnrichmentGraphProvider` (mock or real enrichment, via
`--enrichment-mode`), then calls the exact same `run_comparison_experiment` this section's tests use.
It requires no proprietary or externally-downloaded data to exist in this repository: with nothing
configured, it exits cleanly with an explanatory message (`"Nothing was fabricated; there is simply
nothing configured to compare."`) rather than fabricating a result — verified directly in
`tests/ml/experiments/test_cli.py`, alongside a full run against small local CSV fixtures (still
synthetic, still clearly not real data) proving the wiring itself works end to end. **Real
historical infrastructure still can't be reconstructed** — see "Historical enrichment limitation"
above; `LiveEnrichmentGraphProvider`-backed samples only produce a usable graph when their
`reference_time` is close to "now", the same limitation the graph branch already documents.

**Experiment artifacts.** `ml.experiments.artifacts.write_comparison_artifacts` writes to the same
`artifacts/experiments/<experiment-id>/` convention both branches already use individually:
`config.json`, `split_summary.json` (shared boundaries, counts, time ranges, coverage),
`metrics.json` (both models' full/joint/cold-start-grouped/truncation-grouped metrics + calibration),
`comparison_predictions.jsonl`, `error_analysis.json` (per-category sample ID lists),
`coverage.json`, `disagreement.json`, a generated `README.md` (stamped `SYNTHETIC / PIPELINE
VALIDATION ONLY` whenever `dataset_description` says so), and both models' checkpoints
(`graph_model.pt`/`.json` via `GraphSAGEModelStore`, `semantic_model.pt`/`.json` via
`SemanticModelStore`). Never committed — see `.gitignore` below.

**Synthetic pipeline validation — not a benchmark.** This repository still ships no real
phishing/legitimate URL dataset (identical situation to both branches individually). The full
comparison pipeline — shared split, independent training, threshold selection, joint-subset
evaluation, cold-start/truncation stratification, error analysis, disagreement, correlation,
artifacts, checkpoint reload — runs successfully end to end against a small, checked-in synthetic
fixture (`tests/ml/experiments/fixtures.py`, deliberately including domains with **no** graph
coverage, so the coverage statistics this milestone exists to report have something real to
demonstrate). **No number produced by any synthetic run — in this README, in a test, or from the CLI
against the local fixtures in `tests/ml/experiments/test_cli.py` — is a real-world result, and none
of it supports a claim that either modality outperforms the other.** That comparison can only be made
once a genuine legitimate-URL source is supplied.

**CPU performance.** Measured on this project's development machine against the 30-sample synthetic
comparison fixture, single-threaded CPU, no GPU — timings only, explicitly excluding any
infrastructure-enrichment latency (measured separately from either model's own inference, per this
milestone's spec):

| Stage | Observed |
|---|---|
| Graph feature construction (encode + tensor build) | ~0.6ms |
| GraphSAGE inference | ~2.4ms |
| Semantic tokenization | ~0.2ms |
| Transformer inference | ~4.1ms |
| Comparison aggregation (coverage/manifest/disagreement/correlation/calibration) | ~0.5ms |

**Dependencies.** **No new dependencies.** Correlation and calibration are plain Python arithmetic,
reusing `ml.graphsage.metrics.fractional_ranks` rather than adding `numpy`/`scipy`. The Dockerfile is
unchanged; the backend image was rebuilt with Podman and stayed at the same **~1.15GB**, reached
`healthy`, and ran the full comparison pipeline — including `python -m ml.experiments.compare_modalities`
itself, against local CSV fixtures with `--enrichment-mode mock` — successfully inside the running
container under Python 3.12.

## Configuration

All settings are environment variables prefixed `PHISHSCAN_` (see `.env.example`):

| Variable                          | Default                | Notes |
|-----------------------------------|-------------------------|-------|
| `PHISHSCAN_ENVIRONMENT`           | `development`           | `development` / `test` / `production` |
| `PHISHSCAN_LOG_LEVEL`             | `INFO`                  | |
| `PHISHSCAN_CORS_ORIGINS`          | `http://localhost:3000,http://127.0.0.1:3000` | comma-separated |
| `PHISHSCAN_ENRICHMENT_MODE`       | `mock`                  | `mock` or `real` — see "Enrichment" above |
| `PHISHSCAN_PERSISTENCE`           | `sqlite`                | `sqlite` (durable) or `memory` (lost on restart) |
| `PHISHSCAN_PERSISTENCE_PATH`      | `var/phishscan.db`      | SQLite file; parent dir is created if missing |
| `PHISHSCAN_PROVIDER_TIMEOUT_SECONDS` | `5`                   | per DNS query / HTTP request — DNS, RDAP, and the IANA bootstrap fetch only |
| `PHISHSCAN_CT_REQUEST_TIMEOUT_SECONDS` | `3.0`               | per crt.sh HTTP request — see "Certificate transparency latency" above |
| `PHISHSCAN_CT_MAX_ATTEMPTS`       | `2`                     | attempts within the CT time budget below |
| `PHISHSCAN_CT_TIME_BUDGET_SECONDS` | `6.0`                  | hard ceiling on the entire CT lookup |
| `PHISHSCAN_{DNS,RDAP,CT,ASN}_API_KEY` | *(empty)*             | unused — none of the four real providers need a credential |

## Container

See the root [README](../README.md) for Docker/Podman build and run instructions covering both
services together.

## What this build deliberately does not do

- No campaign classification, no threat attribution, no relationship-confidence scoring, and no
  AI-generated graph or comparison analysis. The relationship provenance and investigation-comparison
  work (see "Infrastructure graph" and "Investigation comparison" above) shows WHAT is connected and
  WHAT changed between two observations — real fields, real diffs, real timestamps — never WHY an
  infrastructure network might be malicious. That claim waits until the research model has actually
  been validated, not before.
- No trained-and-deployed model of any kind. Inductive GraphSAGE (`src/ml/graphsage/`) with a
  graph-only training/evaluation pipeline (`src/ml/dataset/`) **and** an independent URL-semantic
  Transformer with its own training/evaluation pipeline (`src/ml/semantic/`, see "Semantic
  Transformer" above) both exist and are fully tested — `GraphOnlyModel` and `SemanticOnlyModel`
  genuinely can be trained on labels now, each in isolation — but neither is wired into the API,
  neither is fused with the other or with anything else, no trained checkpoint of either kind is
  committed to this repository, and this repository ships no actual phishing/legitimate dataset for
  either modality: every test and example run uses a small, synthetic, clearly-marked fixture. No
  performance number anywhere in this codebase is a real-world result.
- No fusion gate, no hybrid classifier, no combination of the graph and semantic branches of any
  kind — deliberately deferred to a later milestone, after both modalities have been independently
  validated. `ml/graphsage/` and `ml/semantic/` do not import each other (two narrow, documented,
  generic-utility exceptions aside — see "Semantic Transformer" above); nothing in either package
  knows the other exists architecturally. `ml/experiments/` (see "Graph vs. semantic comparison"
  above) trains and evaluates both models side by side under a controlled protocol — coverage,
  per-group metrics, disagreement, correlation — but concatenates, weights, or gates nothing; it
  produces the evidence a future fusion design would need, not the fusion itself, and draws no
  conclusion about which modality is better from what is still entirely synthetic data.
- No real historical infrastructure reconstruction. Live enrichment only ever describes "now" — see
  "Historical enrichment limitation" above for exactly what that does and doesn't support.
- No changes to the fusion gate or the phishing classifier beyond what already existed:
  `SemanticDetector`, `GraphDetector`, and `FusionDetector` are still deterministic mocks
  regardless of `PHISHSCAN_ENRICHMENT_MODE` — real enrichment (or a real graph/semantic embedding)
  doesn't make the verdict real.
- No webpage crawling, no HTML rendering, no favicon fetching, no browser automation.
- No database. Investigations — and the graph snapshot built for each one — live in memory only and
  don't survive a restart.
- No Redis. Nothing here caches yet, though the provider boundary (`EnrichmentService` →
  `Provider`) is exactly where a cache would sit later, without touching any provider itself.
- No auth, no billing, no PDF export, no background job queue.
- No execution of anything from a submitted URL. The backend never renders, fetches, or follows
  redirects on the target site, and never opens a network connection to a target's resolved
  infrastructure — see "Security" under Enrichment above for what it does instead.

All of the above are deliberate scope boundaries for this stage of the project, not oversights.
