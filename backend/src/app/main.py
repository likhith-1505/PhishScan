"""FastAPI application factory — the composition root for the HTTP layer.

Run locally with `uvicorn app.main:app --reload` (from `backend/src`, or
`backend/run.py`, see the README). Nothing in this module knows how an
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
from api.routes import health, investigations
from config.settings import get_settings
from utils.logging import configure_logging

API_V1_PREFIX = "/api/v1"


@asynccontextmanager
async def _lifespan(_: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    configure_logging(settings.log_level)
    yield


def create_app() -> FastAPI:
    settings = get_settings()

    app = FastAPI(
        title="PhishScan Investigation API",
        description=(
            "The investigation pipeline foundation for PhishScan, by Lukstack.\n\n"
            "Every provider and detection model behind this API is a deterministic mock in "
            "this build — see `isMock` on every investigation result. The pipeline shape, "
            "domain model, and API contract are what this milestone establishes; the machine "
            "learning models and live enrichment providers are not implemented yet."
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
    )

    install_exception_handlers(app)

    app.include_router(health.router, prefix=API_V1_PREFIX)
    app.include_router(investigations.router, prefix=API_V1_PREFIX)

    return app


app = create_app()
