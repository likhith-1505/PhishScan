"""URL validation and normalization.

This is deliberately conservative: it validates and canonicalizes, it does
not rewrite. It never resolves DNS (that's the enrichment stage's job) and
never guesses at intent — a URL with a query string keeps its query string,
a URL with an odd path keeps its odd path. The only things it changes are
things that are provably equivalent: hostname casing, a trailing root dot
on the hostname ("example.com." is DNS-equivalent to "example.com"), and a
trailing fragment, which browsers never send to a server anyway.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from domain.errors import InvalidUrlError
from domain.investigation.url import NormalizedUrl

_ALLOWED_SCHEMES = {"http", "https"}
_MAX_URL_LENGTH = 2048


def _is_ipv6_literal(hostname: str) -> bool:
    """True for the bracket-stripped host of an IPv6 URL, e.g. `https://[::1]/`.

    `urlsplit(...).hostname` returns IPv6 literals with their brackets
    already removed ("::1", "2606:2800:220::1"), which makes them
    indistinguishable from a bare single-label name by the dot heuristic
    below — they contain no ".". They are valid `http(s)` hosts (RFC 3986
    §3.2.2) and the ASN provider already supports IPv6 explicitly, so they
    must not be rejected. Brackets also have to be restored when
    reassembling `canonical`, or the result is an unparseable URL.
    """
    try:
        return isinstance(ipaddress.ip_address(hostname), ipaddress.IPv6Address)
    except ValueError:
        return False


def normalize_url(raw_url: str) -> NormalizedUrl:
    """Validate `raw_url` and return its canonical form.

    Raises `InvalidUrlError` for anything that isn't a well-formed,
    absolute `http(s)` URL with a hostname.
    """
    candidate = raw_url.strip()

    if not candidate:
        raise InvalidUrlError("The URL must not be empty.")
    if len(candidate) > _MAX_URL_LENGTH:
        raise InvalidUrlError(f"The URL must not exceed {_MAX_URL_LENGTH} characters.")
    if any(char.isspace() for char in candidate):
        raise InvalidUrlError("The URL must not contain whitespace.")

    try:
        parsed = urlsplit(candidate)
    except ValueError as exc:
        raise InvalidUrlError("The supplied URL could not be parsed.") from exc

    scheme = parsed.scheme.lower()
    if not scheme:
        raise InvalidUrlError("The URL must be absolute and include a scheme, e.g. https://.")
    if scheme not in _ALLOWED_SCHEMES:
        raise InvalidUrlError(f"Unsupported URL scheme '{scheme}'. Only http and https are supported.")

    try:
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        # urlsplit raises ValueError lazily, on `.port`/`.hostname` access, for
        # things like an out-of-range port number.
        raise InvalidUrlError("The URL's host or port is invalid.") from exc

    if not hostname:
        raise InvalidUrlError("The URL must include a hostname.")
    # A trailing root dot ("example.com.") is a fully-qualified-domain-name
    # marker, not a distinct hostname — left in place, it breaks anything
    # downstream that assumes the last label is the TLD (RDAP's bootstrap
    # lookup, notably: "example.com.".rsplit(".", 1)[-1] is "", not "com").
    hostname = hostname.rstrip(".")
    is_ipv6 = _is_ipv6_literal(hostname)
    if not is_ipv6 and "." not in hostname and hostname != "localhost":
        raise InvalidUrlError("The URL's hostname does not look complete.")

    path = parsed.path or ""
    query = parsed.query or None

    # An IPv6 host is only a legal URL authority inside brackets.
    canonical = f"{scheme}://[{hostname}]" if is_ipv6 else f"{scheme}://{hostname}"
    if port is not None:
        canonical += f":{port}"
    canonical += path
    if query:
        canonical += f"?{query}"

    return NormalizedUrl(
        original=raw_url,
        scheme=scheme,
        hostname=hostname,
        port=port,
        path=path,
        query=query,
        canonical=canonical,
    )
