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
from urllib.parse import unquote, urlsplit

from domain.errors import InvalidUrlError
from domain.investigation.url import NormalizedUrl

_ALLOWED_SCHEMES = {"http", "https"}
_MAX_URL_LENGTH = 2048

# RFC 1035 §2.3.4. Enforced here rather than left to whichever provider trips
# over it first: an over-long name is not a name any of them can resolve, and
# the failure should say so at the boundary instead of arriving as "this
# domain has no records".
_MAX_HOSTNAME_LENGTH = 253
_MAX_LABEL_LENGTH = 63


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


def _to_ascii_hostname(hostname: str) -> str:
    """Return `hostname` in its ASCII (punycode) form.

    Every consumer of `NormalizedUrl.hostname` needs the A-label form, and
    before this they disagreed about who was responsible for producing it:
    dnspython IDNA-encodes internally, so DNS happened to query the right
    name, while the crt.sh query string and the RDAP path were built by
    percent-encoding the raw UTF-8 — so `ехample.com` (Cyrillic) was looked
    up as `%D0%B5%D1%85ample.com`, a name that exists in neither registry.
    Registration and certificate evidence for an IDN target was therefore
    silently wrong or absent, which matters most for exactly the homograph
    domains this product exists to examine.

    The graph already canonicalized to punycode (`canonical_domain`), so the
    subject's node identity and the name actually queried also disagreed.
    Encoding once, here, makes every downstream consumer agree by
    construction.

    A hostname that cannot be IDNA-encoded is rejected rather than passed
    through: it is not a name any of these providers can resolve, and a
    silent failure downstream reads as "this domain has no records".
    """
    if hostname.isascii():
        return hostname
    try:
        return hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidUrlError("The URL's hostname is not a valid internationalized domain name.") from exc


def _reject_malformed_labels(hostname: str) -> None:
    """Reject hostnames DNS cannot represent, at the boundary.

    An empty label — `example..com`, `.example.com`, `..example.com` — was
    accepted and handed to dnspython, which raises `EmptyLabel` from inside the
    resolver. An invalid name should be refused where the user can be told
    why, not surface downstream as a provider error that reads like a fact
    about the domain.
    """
    if len(hostname) > _MAX_HOSTNAME_LENGTH:
        raise InvalidUrlError(
            f"The URL's hostname must not exceed {_MAX_HOSTNAME_LENGTH} characters."
        )
    labels = hostname.split(".")
    if any(not label for label in labels):
        raise InvalidUrlError("The URL's hostname contains an empty label.")
    if any(len(label) > _MAX_LABEL_LENGTH for label in labels):
        raise InvalidUrlError(
            f"The URL's hostname has a label longer than {_MAX_LABEL_LENGTH} characters."
        )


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

    # Percent-decode *before* any other check. A percent-encoded hostname
    # otherwise walks straight past every guard below and reaches the
    # providers as a literal `%`-containing string:
    #
    #   https://exa%00mple.com     NUL, past the control-character check
    #   https://exa%0d%0ample.com  CRLF, past the whitespace check
    #   https://%65xample.com      the same target as example.com, second identity
    #   https://ex%C3%A4mple.com   UTF-8 for exämple.com, never IDNA-encoded
    #
    # `urlsplit` does not decode the host, so this is the only place it can
    # happen. Only the hostname is decoded — a path is opaque and its encoding
    # is meaningful, so `canonical` keeps it verbatim.
    hostname = unquote(hostname).lower()

    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in hostname):
        raise InvalidUrlError("The URL's hostname contains control characters.")
    if any(char.isspace() for char in hostname):
        raise InvalidUrlError("The URL's hostname contains whitespace.")
    if "%" in hostname:
        # Left over from malformed encoding (`%zz`), which `unquote` passes
        # through untouched. Not a character that can appear in a hostname.
        raise InvalidUrlError("The URL's hostname contains invalid characters.")
    # A trailing root dot ("example.com.") is a fully-qualified-domain-name
    # marker, not a distinct hostname — left in place, it breaks anything
    # downstream that assumes the last label is the TLD (RDAP's bootstrap
    # lookup, notably: "example.com.".rsplit(".", 1)[-1] is "", not "com").
    hostname = hostname.rstrip(".")
    is_ipv6 = _is_ipv6_literal(hostname)
    if not is_ipv6:
        _reject_malformed_labels(hostname)
        hostname = _to_ascii_hostname(hostname)
        # Re-checked after encoding: IDNA can lengthen a label well past the
        # limit ("ä" is one character and five in punycode).
        _reject_malformed_labels(hostname)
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
