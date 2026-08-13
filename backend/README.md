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

FastAPI · Pydantic v2 · pydantic-settings · uvicorn · httpx · dnspython · pytest · mypy (strict) · ruff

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
python -m pytest          # 110 tests, all offline and deterministic — real providers are tested
                           # against mocked DNS/HTTP boundaries, never a live network (see "Enrichment")
python -m mypy src        # strict mode
python -m ruff check .
```

## API surface

Three endpoints, all under `/api/v1`:

| Method | Path                          | Purpose                                             |
|--------|-------------------------------|------------------------------------------------------|
| GET    | `/health`                     | Liveness/readiness check                              |
| POST   | `/investigations`              | Run the full pipeline against a URL, synchronously   |
| GET    | `/investigations/{id}`         | Look up a previously completed investigation          |

`POST /investigations` takes `{"url": "https://example.com"}` and returns the full
`InvestigationResult` — verdict, risk score, confidence, evidence coverage, findings, the
infrastructure graph, DNS/certificate/registrar data, related domains, and more. Failures come
back as `{"error": {"code": "...", "message": "..."}}`, never a stack trace.

Full request/response schemas, example payloads, and failure modes are in the generated docs at
`/docs` (Swagger UI) and `/redoc`.

## How it's put together

```
src/domain/           the model — enums, InvestigationResult, Finding/Evidence, the infrastructure
                       graph, detection signals. No knowledge of HTTP, providers, or persistence.
src/providers/         DnsProvider, RdapProvider, CertificateTransparencyProvider, AsnProvider —
                       abstract interfaces, each with a mock implementation and a real one
                       (resolver.py, client.py, crt_sh.py, client.py). Nothing above this layer
                       knows or cares which is behind the interface. source.py, errors.py, and
                       http.py hold what every real provider shares: source-attribution metadata,
                       a typed error vocabulary, and a retry-with-backoff GET helper.
src/services/
  enrichment/           runs the providers concurrently, degrades gracefully if one fails, logs
                        investigation_id/provider/duration/success/error_code for every call
  graph/                builds the infrastructure graph from enrichment results; computes graph
                        context (how much structure exists to reason over)
  detection/            SemanticDetector / GraphDetector / FusionDetector interfaces + mocks.
                        Fusion's graph_weight scales with graph context — a sparse graph never
                        gets to vote as heavily as a rich one, even in this mock build.
  findings/             turns structured evidence into human-readable Findings via deterministic
                        rules — no LLM, no free text generation
  investigation/        normalize_url() + the orchestrator that wires everything above together
src/repositories/      InvestigationRepository interface + an in-memory implementation
src/api/                request/response schemas (camelCase over the wire), route handlers,
                        exception → HTTP error mapping
src/app/                composition root (dependencies.py) and the FastAPI app factory (main.py)
src/mocks/              shared deterministic mock data generation (seeded by hostname)
src/config/             environment-based settings (pydantic-settings)
tests/                  110 tests: URL normalization, graph construction, graph context, finding
                        generation, fusion weighting, orchestration, the API layer, and every real
                        provider's parsing and error handling against a mocked DNS/HTTP boundary
```

`app/dependencies.py` is the only file that imports a concrete provider or detector implementation
— everything else depends on the abstract interfaces in `providers/*/interface.py` and
`services/detection/*.py`. `get_dns_provider()`, `get_rdap_provider()`, `get_certificate_provider()`,
and `get_asn_provider()` are the four functions that switch between mock and real based on
`PHISHSCAN_ENRICHMENT_MODE` — that's the entire surface a future real detector would touch too.

## Enrichment

`PHISHSCAN_ENRICHMENT_MODE` (see `.env.example`) picks between two complete, interface-compatible
sets of providers:

- `mock` (the default) — deterministic, fabricated, fully offline. What every test, the frontend's
  demo flow, and CI run against.
- `real` — live DNS resolution, RDAP registration lookup, crt.sh certificate transparency search,
  and a Team Cymru ASN lookup. Makes real network requests on every investigation.

```bash
PHISHSCAN_ENRICHMENT_MODE=real uvicorn app.main:app --app-dir src
```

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

**Certificate transparency.** `providers/ct/crt_sh.py` queries
[crt.sh](https://crt.sh/)'s JSON search API for the hostname, aggregates SAN entries across its
most recent logged certificates with duplicates removed, and picks whichever certificate is
current and unexpired to report in detail. SAN entries other than the hostname itself become
`related_domains` — the same field the mock provider has always populated, which is exactly what
lets the graph builder draw `structurally_identical_to` edges to sibling domains with no change on
the graph side at all. One limitation worth knowing: crt.sh only ever sees certificates that were
submitted to a public CT log, which in practice means CA-issued certificates. A genuinely
self-signed certificate is essentially never logged, so `certificate: null` from this provider
means "no logged certificate found" — not "this domain has no TLS" and not "this domain uses a
self-signed certificate." Those three are indistinguishable from a CT log's point of view.

**ASN.** `providers/asn/client.py` uses
[Team Cymru](https://team-cymru.com/community-services/ip-asn-mapping/)'s free, unauthenticated
DNS-based IP-to-ASN service (two plain TXT queries) rather than MaxMind. It's the simpler option
for a first real implementation — no account, no license key, no local database file to keep
updated. `AsnProvider` is still the abstraction `EnrichmentService` depends on, so a MaxMind-backed
implementation, or anything else, can be dropped in later without touching what's above it.
Supports IPv4 and IPv6, though it doesn't represent multi-origin/anycast prefixes announced by more
than one ASN at once — it just reports whichever origin comes back first.

**How failures are handled.** Every provider raises a typed `ProviderError` rather than letting an
unclassified exception escape — see `providers/errors.py` for the full code list
(`DNS_TIMEOUT`, `RDAP_NOT_FOUND`, `CT_UNAVAILABLE`, `ASN_LOOKUP_FAILED`, and so on). `EnrichmentService`
catches every one of those, and any other exception as a fallback, and degrades that single field
to `null` instead of failing the whole investigation. That's currently a uniform, fail-open policy
across all four providers, DNS included. Every call, success or failure, gets logged with
`investigation_id`, `provider`, `duration_ms`, `success`, and `error_code` where applicable, so a
real deployment can reconstruct an end-to-end latency picture from logs alone without any extra
instrumentation.

**Being polite about it.** These are free, public services with no formal uptime guarantee, and
this project treats them accordingly. Every HTTP request carries an identifying `User-Agent`
(`providers/http.py`) and goes through a shared, bounded retry helper — up to three attempts with
exponential backoff, retrying only on timeouts, connection errors, HTTP 429, and 5xx. Other 4xx
responses aren't retried, since those are the server's definitive answer rather than a "try again
in a moment" signal. `PHISHSCAN_PROVIDER_TIMEOUT_SECONDS` (default 5s) bounds every individual DNS
query and HTTP request. Each investigation makes exactly one request per provider — four total,
plus one IANA bootstrap fetch that's cached after the first — nothing here polls, crawls, or loops.
crt.sh in particular is community-run and does have periods of slowness or outright unavailability;
that was observed directly while building this, more than once. None of that is treated as
unusual — a crt.sh failure degrades that one part of the graph and nothing else, exactly as
designed. If you do point production traffic at `real` mode, it's worth having your own sense of
these services' rate limits and acceptable-use expectations rather than assuming ours is enough.

**Security.** The enrichment layer only ever asks *about* a hostname or IP over DNS, or queries a
fixed, hardcoded external service — crt.sh, the IANA bootstrap registry, whichever RDAP server IANA
names. It never opens an HTTP or TCP connection to whatever a target domain actually resolves to.
That boundary holds even if a malicious domain resolves to something internal, loopback, or a
cloud metadata address: DNS resolution learns the IP as a string, and the ASN provider just
formats that string into a DNS query to Team Cymru — it never connects to it. Nothing in this
backend renders a page, executes JavaScript, downloads a file, or follows a redirect on the target
site, in either mode. See "What this build deliberately does not do" below.

## Configuration

All settings are environment variables prefixed `PHISHSCAN_` (see `.env.example`):

| Variable                          | Default                | Notes |
|-----------------------------------|-------------------------|-------|
| `PHISHSCAN_ENVIRONMENT`           | `development`           | `development` / `test` / `production` |
| `PHISHSCAN_API_HOST`              | `0.0.0.0`                | |
| `PHISHSCAN_API_PORT`              | `8000`                  | |
| `PHISHSCAN_LOG_LEVEL`             | `INFO`                  | |
| `PHISHSCAN_CORS_ORIGINS`          | `http://localhost:3000,http://127.0.0.1:3000` | comma-separated |
| `PHISHSCAN_ENRICHMENT_MODE`       | `mock`                  | `mock` or `real` — see "Enrichment" above |
| `PHISHSCAN_PROVIDER_TIMEOUT_SECONDS` | `5`                   | per DNS query / HTTP request, real providers only |
| `PHISHSCAN_{DNS,RDAP,CT,ASN}_API_KEY` | *(empty)*             | unused — none of the four real providers need a credential |

## Container

See the root [README](../README.md) for Docker/Podman build and run instructions covering both
services together.

## What this build deliberately does not do

- No trained models. `SemanticDetector`, `GraphDetector`, and `FusionDetector` are deterministic
  mocks regardless of `PHISHSCAN_ENRICHMENT_MODE` — real enrichment doesn't make the verdict real.
- No webpage crawling, no HTML rendering, no favicon fetching, no browser automation.
- No database. Investigations live in an in-memory repository and don't survive a restart.
- No Redis. Nothing here caches yet, though the provider boundary (`EnrichmentService` →
  `Provider`) is exactly where a cache would sit later, without touching any provider itself.
- No auth, no billing, no PDF export, no background job queue.
- No execution of anything from a submitted URL. The backend never renders, fetches, or follows
  redirects on the target site, and never opens a network connection to a target's resolved
  infrastructure — see "Security" under Enrichment above for what it does instead.

All of the above are deliberate scope boundaries for this stage of the project, not oversights.
