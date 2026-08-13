"""Minimal structured logging: plain stdlib `logging`, no extra dependency.

Any `extra={...}` passed to a log call is appended to the line as
`key=value` pairs, which is enough structure to grep/parse without pulling
in a JSON logging library for a service this size. Never pass secrets or
full query strings in `extra` — see callers in `services/investigation/`.
"""

from __future__ import annotations

import logging

_STANDARD_ATTRS = set(logging.LogRecord("", 0, "", 0, "", (), None).__dict__) | {"message", "asctime"}


class _KeyValueFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        base = super().format(record)
        extras = {k: v for k, v in record.__dict__.items() if k not in _STANDARD_ATTRS}
        if not extras:
            return base
        rendered = " ".join(f"{k}={v}" for k, v in extras.items())
        return f"{base} | {rendered}"


def configure_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(_KeyValueFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))

    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level.upper())

    # Quiet down third-party access logs to one line per request, no extra noise.
    logging.getLogger("uvicorn.access").setLevel(level.upper())
