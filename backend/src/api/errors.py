"""Maps domain errors (and anything unexpected) to the API's error envelope.

No handler here ever includes an exception's raw message or traceback in
the response body — unexpected errors are logged server-side with full
detail and returned to the client as a generic, stable message instead.
"""

from __future__ import annotations

import logging

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from api.schemas.errors import ErrorResponse
from domain.errors import (
    InvalidUrlError,
    InvestigationFailedError,
    InvestigationNotFoundError,
    PersistenceCorruptionError,
    PhishScanError,
    ReportGenerationFailedError,
    ReportNotFoundError,
    TargetMismatchError,
)

logger = logging.getLogger("phishscan.api")


def _json_error(status_code: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code, content=ErrorResponse.of(code, message).model_dump()
    )


def install_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(InvalidUrlError)
    async def _invalid_url(_: Request, exc: InvalidUrlError) -> JSONResponse:
        return _json_error(status.HTTP_400_BAD_REQUEST, exc.code, exc.message)

    @app.exception_handler(InvestigationNotFoundError)
    async def _not_found(_: Request, exc: InvestigationNotFoundError) -> JSONResponse:
        return _json_error(status.HTTP_404_NOT_FOUND, exc.code, exc.message)

    @app.exception_handler(ReportNotFoundError)
    async def _report_not_found(_: Request, exc: ReportNotFoundError) -> JSONResponse:
        return _json_error(status.HTTP_404_NOT_FOUND, exc.code, exc.message)

    @app.exception_handler(ReportGenerationFailedError)
    async def _report_generation_failed(
        _: Request, exc: ReportGenerationFailedError
    ) -> JSONResponse:
        logger.error("report generation failure", exc_info=True)
        return _json_error(status.HTTP_500_INTERNAL_SERVER_ERROR, exc.code, exc.message)

    @app.exception_handler(TargetMismatchError)
    async def _target_mismatch(_: Request, exc: TargetMismatchError) -> JSONResponse:
        return _json_error(status.HTTP_400_BAD_REQUEST, exc.code, exc.message)

    @app.exception_handler(InvestigationFailedError)
    async def _investigation_failed(_: Request, exc: InvestigationFailedError) -> JSONResponse:
        logger.error("investigation pipeline failure", exc_info=True)
        return _json_error(status.HTTP_500_INTERNAL_SERVER_ERROR, exc.code, exc.message)

    @app.exception_handler(PersistenceCorruptionError)
    async def _persistence_corruption(_: Request, exc: PersistenceCorruptionError) -> JSONResponse:
        # A stored record could not be reconstructed. Server-side data
        # problem, not a client one — 500 — but with its own code so it is
        # not confused with an application bug (`INTERNAL_ERROR`). The
        # message is already generic (see the error's docstring); it names
        # no field and echoes no `ValidationError` detail.
        logger.error("persistence corruption", exc_info=True)
        return _json_error(status.HTTP_500_INTERNAL_SERVER_ERROR, exc.code, exc.message)

    @app.exception_handler(PhishScanError)
    async def _domain_error(_: Request, exc: PhishScanError) -> JSONResponse:
        # Catch-all for any domain error that doesn't have a more specific
        # handler above — still deliberate, still no stack trace.
        return _json_error(status.HTTP_400_BAD_REQUEST, exc.code, exc.message)

    @app.exception_handler(RequestValidationError)
    async def _validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        first_error = exc.errors()[0] if exc.errors() else None
        message = first_error["msg"] if first_error else "The request body is invalid."
        return _json_error(status.HTTP_422_UNPROCESSABLE_CONTENT, "VALIDATION_ERROR", message)

    @app.exception_handler(Exception)
    async def _unhandled(_: Request, exc: Exception) -> JSONResponse:
        logger.exception("unhandled exception")
        return _json_error(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            "An unexpected error occurred while processing the request.",
        )
