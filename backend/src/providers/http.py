"""Shared HTTP request discipline for real providers (RDAP, crt.sh).

Every real provider that speaks HTTP goes through `get_with_retry` rather
than reinventing its own retry loop, so the whole system applies the same
timeout/backoff/retry policy and the same identifying `User-Agent` to every
external request it makes. These are free, third-party services — see
`backend/README.md` for the rate/availability posture this is meant to keep.
"""

from __future__ import annotations

import asyncio

import httpx

USER_AGENT = (
    "PhishScan/0.1 (+https://github.com/lukstack/phishscan; "
    "automated infrastructure-enrichment lookup, not a crawler; "
    "one request per investigated domain)"
)

_DEFAULT_MAX_ATTEMPTS = 3
_DEFAULT_BACKOFF_BASE_SECONDS = 0.5


async def get_with_retry(
    client: httpx.AsyncClient,
    url: str,
    *,
    timeout: float,
    max_attempts: int = _DEFAULT_MAX_ATTEMPTS,
    backoff_base_seconds: float = _DEFAULT_BACKOFF_BASE_SECONDS,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    """GET `url` with a bounded number of attempts and exponential backoff.

    Retries on timeouts, connection-level errors, HTTP 429, and 5xx — the
    "this might work if we ask again shortly" cases. Does **not** retry on
    other 4xx responses; those are the server telling us definitively "no"
    (e.g. 404), and retrying would just be noise against someone else's
    free service.

    Raises the last transport-level exception if every attempt fails to
    connect at all; otherwise returns the final HTTP response (which may
    still be a non-2xx status) after exhausting `max_attempts`, leaving
    status-code interpretation to the caller.
    """
    request_headers = {"User-Agent": USER_AGENT, **(headers or {})}
    last_exc: Exception | None = None
    last_response: httpx.Response | None = None

    for attempt in range(max_attempts):
        try:
            response = await client.get(url, timeout=timeout, headers=request_headers)
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            last_exc = exc
        else:
            if response.status_code < 500 and response.status_code != 429:
                return response
            last_response = response

        if attempt < max_attempts - 1:
            await asyncio.sleep(backoff_base_seconds * (2**attempt))

    if last_response is not None:
        return last_response
    if last_exc is not None:
        raise last_exc
    raise AssertionError("get_with_retry: loop exited without a response or exception")
