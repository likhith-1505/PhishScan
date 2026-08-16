"""Shared CSV/plaintext reading helpers for the concrete adapters.

Kept deliberately tiny — this is `csv.DictReader` plus one timestamp parser,
not a general-purpose data-loading framework. Every adapter that uses this
still owns its own column mapping and label semantics; nothing here guesses
at either.
"""

from __future__ import annotations

import csv
from datetime import UTC, datetime
from pathlib import Path

from ml.dataset.errors import DatasetError, DatasetErrorCode


def read_csv_rows(path: Path, *, source: str) -> list[dict[str, str]]:
    if not path.exists():
        raise DatasetError(DatasetErrorCode.SOURCE_NOT_CONFIGURED, f"'{source}' source path does not exist: {path}")
    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        return [dict(row) for row in reader]


def read_lines(path: Path, *, source: str) -> list[str]:
    if not path.exists():
        raise DatasetError(DatasetErrorCode.SOURCE_NOT_CONFIGURED, f"'{source}' source path does not exist: {path}")
    with path.open(encoding="utf-8") as handle:
        return [line.strip() for line in handle if line.strip() and not line.strip().startswith("#")]


def parse_timestamp(value: str | None) -> datetime | None:
    """Parses an ISO-8601 timestamp (the format every source this project
    supports uses). Returns `None` for empty/missing input rather than
    raising — a record with no timestamp is a legitimate,
    `TemporalConfidence.COLLECTION_TIME` case, not a parse error. A naive
    (timezone-less) timestamp is assumed UTC, since that's what every
    source encountered so far actually means by an unqualified timestamp.
    """
    if not value or not value.strip():
        return None
    text = value.strip()
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise DatasetError(DatasetErrorCode.UNPARSEABLE_RECORD, f"could not parse timestamp {value!r}: {exc}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed
