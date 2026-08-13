"""A single source of "now" so services stay testable.

Prefer `Clock.now()` over calling `datetime.now()` directly anywhere in
`services/` — tests can then inject a fixed clock instead of dealing with
real wall-clock time.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Protocol


class Clock(Protocol):
    def now(self) -> datetime: ...


class SystemClock:
    """The real clock, used in production."""

    def now(self) -> datetime:
        return datetime.now(UTC)


class FixedClock:
    """A clock that always returns the same instant — for deterministic tests."""

    def __init__(self, instant: datetime) -> None:
        self._instant = instant

    def now(self) -> datetime:
        return self._instant
