"""Domain-level error hierarchy.

The API layer catches these and maps each to a structured
`{"error": {"code", "message"}}` response — see `api/errors.py`. Application
code should raise these, not raw `ValueError`/`Exception`, so that mapping
stays exhaustive and deliberate rather than falling through to a generic
500 with a stack trace.
"""

from __future__ import annotations


class PhishScanError(Exception):
    """Base class for all domain errors. `code` is the stable machine-readable identifier."""

    code: str = "INTERNAL_ERROR"

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class InvalidUrlError(PhishScanError):
    code = "INVALID_URL"


class InvestigationNotFoundError(PhishScanError):
    code = "INVESTIGATION_NOT_FOUND"


class InvestigationFailedError(PhishScanError):
    code = "INVESTIGATION_FAILED"


class ReportNotFoundError(PhishScanError):
    code = "REPORT_NOT_FOUND"


class ReportGenerationFailedError(PhishScanError):
    code = "REPORT_GENERATION_FAILED"


class TargetMismatchError(PhishScanError):
    code = "TARGET_MISMATCH"
