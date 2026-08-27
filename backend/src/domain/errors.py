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


class PersistenceCorruptionError(PhishScanError):
    """A stored record could not be reconstructed into its domain object.

    Raised by the repositories when `model_validate_json` rejects a payload
    — malformed JSON, an enum value this build doesn't know, a missing
    required field, an out-of-range score. The record is *not* silently
    repaired or partially loaded (that would present a corrupt investigation
    as a valid one); it fails loudly, but as this typed error rather than a
    bare `ValidationError` so the API answers "a stored record is
    unreadable" instead of a generic "unexpected error", and monitoring can
    tell persistence corruption apart from an application bug.
    """

    code = "PERSISTENCE_CORRUPTION"
