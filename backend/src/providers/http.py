"""Shared HTTP request discipline for real providers (RDAP, crt.sh).

Every real provider that speaks HTTP goes through this module rather than
reinventing its own retry loop, so the whole system applies a consistent
timeout/backoff/retry policy and the same identifying `User-Agent` to every
external request it makes. These are free, third-party services — see
`backend/README.md` for the rate/availability posture this is meant to keep.

`get_with_retry` is the original, simple entry point (RDAP uses it
unchanged). `get_with_retry_tracked` is the same mechanism generalized with
a configurable retryable-status set and optional jitter, and it reports how
many attempts it actually made — crt.sh uses this variant, since its retry
policy is deliberately narrower and its attempt count matters for latency
diagnostics (see `providers/ct/crt_sh.py`).
"""

from __future__ import annotations

import asyncio
import random
from dataclasses import dataclass

import httpx

USER_AGENT = (
    "PhishScan/0.1 (+https://github.com/lukstack/phishscan; "
    "automated infrastructure-enrichment lookup, not a crawler; "
    "one request per investigated domain)"
)

_DEFAULT_MAX_ATTEMPTS = 3
_DEFAULT_BACKOFF_BASE_SECONDS = 0.5

# The broad "this might work if we ask again shortly" set: every 5xx plus
# 429 (rate limited). This is `get_with_retry`'s default and preserves the
# behavior every existing caller (RDAP) already relies on.
DEFAULT_RETRYABLE_STATUSES: frozenset[int] = frozenset({429, *range(500, 600)})

# The narrower set crt.sh hardening uses: the specific "upstream is having a
# bad moment" gateway codes, plus rate limiting. Deliberately excludes 500
# (Internal Server Error) and 501 (Not Implemented) — those more often mean
# "this request will never succeed", not "try again in a second".
NARROW_RETRYABLE_STATUSES: frozenset[int] = frozenset({429, 502, 503, 504})


# A canonicalising redirect is one or two hops in practice; anything longer is
# a loop or a misconfiguration, not something worth chasing.
_MAX_REDIRECTS = 3


async def _get_following_same_origin_redirects(
    client: httpx.AsyncClient,
    url: str,
    *,
    timeout: float,
    headers: dict[str, str],
) -> httpx.Response:
    """GET `url`, following redirects only while they stay on the same origin.

    A redirect that leaves the origin is returned as-is rather than followed,
    so the caller sees the 3xx and classifies it as an unusable response —
    never silently fetching a host it was not configured to reach.
    """
    current = url
    for _ in range(_MAX_REDIRECTS):
        response = await client.get(current, timeout=timeout, headers=headers, follow_redirects=False)
        if not response.is_redirect:
            return response
        location = response.headers.get("location")
        if not location:
            return response
        target = str(response.url.join(location))
        if httpx.URL(target).netloc != httpx.URL(current).netloc:
            return response
        current = target
    return response


@dataclass(frozen=True)
class RetryOutcome:
    response: httpx.Response
    attempts: int


async def _request_with_retry(
    client: httpx.AsyncClient,
    url: str,
    *,
    timeout: float,
    max_attempts: int,
    backoff_base_seconds: float,
    retryable_statuses: frozenset[int],
    jitter_ratio: float,
    headers: dict[str, str] | None,
) -> RetryOutcome:
    request_headers = {"User-Agent": USER_AGENT, **(headers or {})}
    last_exc: Exception | None = None
    last_response: httpx.Response | None = None
    attempts = 0

    for attempt in range(max_attempts):
        attempts = attempt + 1
        try:
            # Redirects are followed deliberately, not left to whichever
            # default the HTTP library happens to ship. crt.sh demonstrably
            # issues them (its plain-HTTP endpoint answers 301), and a
            # provider that treats a 3xx as a non-200 reports a perfectly
            # normal response as an upstream outage — the same class of
            # misdiagnosis as reading an error page as "no results".
            #
            # Bounded, and only within the origin we were configured to talk
            # to: these providers query a fixed, operator-configured host, and
            # following a redirect off it would let whoever controls that host
            # steer the request somewhere this service never intended to
            # reach. See `providers/net_guard.py` for the same principle
            # applied to live TLS.
            response = await _get_following_same_origin_redirects(
                client, url, timeout=timeout, headers=request_headers
            )
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            last_exc = exc
        else:
            if response.status_code not in retryable_statuses:
                return RetryOutcome(response=response, attempts=attempts)
            last_response = response

        if attempt < max_attempts - 1:
            delay = backoff_base_seconds * (2**attempt)
            if jitter_ratio > 0:
                delay += random.uniform(0, delay * jitter_ratio)
            await asyncio.sleep(delay)

    if last_response is not None:
        return RetryOutcome(response=last_response, attempts=attempts)
    if last_exc is not None:
        raise last_exc
    raise AssertionError("_request_with_retry: loop exited without a response or exception")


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

    Retries on timeouts, connection-level errors, HTTP 429, and any 5xx —
    the "this might work if we ask again shortly" cases. Does **not** retry
    on other 4xx responses; those are the server telling us definitively
    "no" (e.g. 404), and retrying would just be noise against someone
    else's free service.

    Raises the last transport-level exception if every attempt fails to
    connect at all; otherwise returns the final HTTP response (which may
    still be a non-2xx status) after exhausting `max_attempts`, leaving
    status-code interpretation to the caller.
    """
    outcome = await _request_with_retry(
        client,
        url,
        timeout=timeout,
        max_attempts=max_attempts,
        backoff_base_seconds=backoff_base_seconds,
        retryable_statuses=DEFAULT_RETRYABLE_STATUSES,
        jitter_ratio=0.0,
        headers=headers,
    )
    return outcome.response


async def get_with_retry_tracked(
    client: httpx.AsyncClient,
    url: str,
    *,
    timeout: float,
    max_attempts: int = _DEFAULT_MAX_ATTEMPTS,
    backoff_base_seconds: float = _DEFAULT_BACKOFF_BASE_SECONDS,
    retryable_statuses: frozenset[int] = DEFAULT_RETRYABLE_STATUSES,
    jitter_ratio: float = 0.0,
    headers: dict[str, str] | None = None,
) -> RetryOutcome:
    """Like `get_with_retry`, but configurable about which statuses are
    worth retrying, supports backoff jitter, and reports how many attempts
    it actually made — for a caller (crt.sh) that wants a narrower retry
    policy than the default and needs the attempt count for logging.
    """
    return await _request_with_retry(
        client,
        url,
        timeout=timeout,
        max_attempts=max_attempts,
        backoff_base_seconds=backoff_base_seconds,
        retryable_statuses=retryable_statuses,
        jitter_ratio=jitter_ratio,
        headers=headers,
    )
