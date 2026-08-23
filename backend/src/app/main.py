"""FastAPI application factory — the composition root for the HTTP layer.

Run locally with `uvicorn app.main:app --app-dir src --reload` from
`backend/` (see the README). Nothing in this module knows how an
investigation is actually carried out — see `app/dependencies.py` for
where the pipeline is wired together, and
`services/investigation/orchestrator.py` for the pipeline itself.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api.errors import install_exception_handlers
from api.routes import health, investigations, reports
from app.dependencies import close_providers
from config.settings import get_settings
from utils.logging import configure_logging

API_V1_PREFIX = "/api/v1"


@asynccontextmanager
async def _lifespan(_: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    configure_logging(settings.log_level)
    yield
    await close_providers()


def create_app() -> FastAPI:
    settings = get_settings()

    app = FastAPI(
        title="PhishScan Investigation API",
        description=(
            "The investigation pipeline for PhishScan, by Lukstack.\n\n"
            "Infrastructure enrichment (DNS, RDAP, live TLS, certificate transparency, ASN) "
            "runs against live providers; a provider that fails contributes no evidence rather "
            "than fabricated evidence. Detection (the semantic, graph and fusion components that "
            "produce the verdict and risk score) is a set of deterministic rules, not a trained "
            "model — every result reports `modelStatus: not_deployed` and carries no model "
            "confidence. Real detection models are a separate, later milestone."
        ),
        version="0.1.0",
        lifespan=_lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST"],
        allow_headers=["*"],
        # `Content-Disposition` isn't on the CORS response-header safelist —
        # without this, `response.headers.get("content-disposition")` in
        # HttpInvestigationService.downloadReport silently returns null on a
        # cross-origin request, and the frontend falls back to a report-id
        # filename instead of the real `phishscan-report-<domain>.pdf`.
        expose_headers=["Content-Disposition"],
    )

    install_exception_handlers(app)

    app.include_router(health.router, prefix=API_V1_PREFIX)
    app.include_router(investigations.router, prefix=API_V1_PREFIX)
    app.include_router(reports.router, prefix=API_V1_PREFIX)

    return app


app = create_app()
