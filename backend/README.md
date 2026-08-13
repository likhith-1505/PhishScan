# PhishScan backend

The investigation API behind PhishScan. It's a FastAPI service that takes a URL, runs it through a
pipeline (normalize → enrich → build an infrastructure graph → score → generate findings), and
returns a fully-typed result that matches the frontend's domain model exactly.

Every provider and detection model in this build is a **deterministic mock** — there's no live
DNS/RDAP/crt.sh/ASN lookup and no trained ML model behind the scores yet. What's real is the
architecture: the pipeline shape, the provider/detector interfaces, the API contract, and the
error handling. Swapping a mock provider for a live one, or a mock detector for a trained model,
is a matter of writing a new class against an existing interface — nothing about the orchestrator,
the API layer, or the response shape needs to change. Every response is marked `"isMock": true` so
this is never ambiguous to a consumer.

## Stack

FastAPI · Pydantic v2 · pydantic-settings · uvicorn · httpx · pytest · mypy (strict) · ruff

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

No API keys or paid services are required to run this — the four `PHISHSCAN_*_API_KEY` settings in
`.env.example` are there for when live providers are wired in later, and are left empty here on
purpose.

### Tests, types, lint

```bash
python -m pytest          # 65 tests, all against mock providers with a fixed clock — fully deterministic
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
back as `{"error": {"code": "...", "message": "..."}}` — never a stack trace.

Full request/response schemas, example payloads, and failure modes are in the generated docs at
`/docs` (Swagger UI) and `/redoc`.

## How it's put together

```
src/domain/          the model — enums, InvestigationResult, Finding/Evidence, the infrastructure
                      graph, detection signals. No knowledge of HTTP, providers, or persistence.
src/providers/        DnsProvider, RdapProvider, CertificateTransparencyProvider, AsnProvider —
                      abstract interfaces, each with a `mock/` implementation. Nothing above this
                      layer knows or cares that these are mocks.
src/services/
  enrichment/          runs the providers concurrently, degrades gracefully if one fails
  graph/               builds the infrastructure graph from enrichment results; computes graph
                       context (how much structure exists to reason over)
  detection/           SemanticDetector / GraphDetector / FusionDetector interfaces + mocks.
                       Fusion's graph_weight scales with graph context — a sparse graph never
                       gets to vote as heavily as a rich one, even in this mock build.
  findings/            turns structured evidence into human-readable Findings via deterministic
                       rules — no LLM, no free text generation
  investigation/        normalize_url() + the orchestrator that wires everything above together
src/repositories/     InvestigationRepository interface + an in-memory implementation
src/api/               request/response schemas (camelCase over the wire), route handlers,
                       exception → HTTP error mapping
src/app/               composition root (dependencies.py) and the FastAPI app factory (main.py)
src/mocks/             shared deterministic mock data generation (seeded by hostname)
src/config/            environment-based settings (pydantic-settings)
tests/                 65 tests covering URL normalization, graph construction, graph context,
                       finding generation, fusion weighting, orchestration, and the API layer
```

`app/dependencies.py` is the only file that imports a concrete provider or detector implementation
— everything else depends on the abstract interfaces in `providers/*/interface.py` and
`services/detection/*.py`. That's the seam a real provider or a real model gets wired in at later.

## Configuration

All settings are environment variables prefixed `PHISHSCAN_` (see `.env.example`):

| Variable                          | Default                | Notes |
|-----------------------------------|-------------------------|-------|
| `PHISHSCAN_ENVIRONMENT`           | `development`           | `development` / `test` / `production` |
| `PHISHSCAN_API_HOST`              | `0.0.0.0`                | |
| `PHISHSCAN_API_PORT`              | `8000`                  | |
| `PHISHSCAN_LOG_LEVEL`             | `INFO`                  | |
| `PHISHSCAN_CORS_ORIGINS`          | `http://localhost:3000,http://127.0.0.1:3000` | comma-separated |
| `PHISHSCAN_PROVIDER_TIMEOUT_SECONDS` | `5`                   | not yet enforced by the mock providers, reserved for live ones |
| `PHISHSCAN_{DNS,RDAP,CT,ASN}_API_KEY` | *(empty)*             | unused until live providers exist |

## Container

See the root [README](../README.md) for Docker/Podman build and run instructions covering both
services together.

## What this build deliberately does not do

- No live enrichment (DNS/RDAP/crt.sh/ASN) — providers are mocked behind real interfaces
- No trained models — `SemanticDetector`/`GraphDetector`/`FusionDetector` are deterministic mocks
- No database — investigations live in an in-memory repository and don't survive a restart
- No auth, no billing, no PDF export, no background job queue
- No execution of anything from a submitted URL: the backend never renders, fetches, or follows
  redirects on the target site, and never touches internal network addresses

All of the above are deliberate scope boundaries for this stage, not oversights.
